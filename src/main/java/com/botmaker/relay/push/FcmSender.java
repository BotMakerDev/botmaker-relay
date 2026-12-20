// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.push;

import com.botmaker.relay.RelayServer;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

/**
 * Sends through FCM's HTTP v1 API with the JDK only. It reads a Google service-account key file, signs a JWT with its
 * private key, trades it at the key's {@code token_uri} for an access token (kept until 60 s before it expires), and
 * posts the notification. The message is fixed: a title and a body, nothing else. The key, the JWT, the access token
 * and the FCM tokens are never logged or put in an error message.
 */
public final class FcmSender implements PushSender {

    static final URI FCM_BASE = URI.create("https://fcm.googleapis.com");
    static final String TITLE = "BotMaker Pilot";
    static final String BODY = "A run is waiting for you.";

    private static final String SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
    private static final String GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    private static final Duration JWT_LIFETIME = Duration.ofHours(1);
    private static final Duration TOKEN_MARGIN = Duration.ofSeconds(60);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final String projectId;
    private final String clientEmail;
    private final URI tokenUri;
    private final PrivateKey privateKey;
    private final URI sendUri;
    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    // Guarded by this.
    private String accessToken;
    private Instant accessTokenUntil = Instant.MIN;

    /**
     * Reads the key file now, so a wrong one stops the start rather than the first wake. Throws
     * {@link IOException} when the file cannot be read and {@link IllegalArgumentException} when it is not a
     * service-account key; the message never quotes the file.
     */
    public FcmSender(Path serviceAccountKey) throws IOException {
        this(serviceAccountKey, FCM_BASE);
    }

    /** As above, posting to {@code fcmBase} (tests use a fake server; the token address comes from the key file). */
    FcmSender(Path serviceAccountKey, URI fcmBase) throws IOException {
        JsonNode key;
        try {
            key = JSON.readTree(Files.readString(serviceAccountKey));
        } catch (JsonProcessingException e) {
            throw notAKey();        // not e as the cause: a parser's message can quote the file
        }
        this.projectId = field(key, "project_id");
        this.clientEmail = field(key, "client_email");
        this.tokenUri = URI.create(field(key, "token_uri"));
        this.privateKey = parse(field(key, "private_key"));
        this.sendUri = URI.create(fcmBase.toString().replaceAll("/+$", "") + "/v1/projects/" + projectId
                + "/messages:send");
    }

    @Override
    public Result send(String fcmToken) {
        try {
            String access = accessToken();
            if (access == null) return Result.FAILED;
            HttpRequest request = HttpRequest.newBuilder(sendUri)
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", "Bearer " + access)
                    .header("Content-Type", "application/json; charset=UTF-8")
                    .POST(HttpRequest.BodyPublishers.ofString(message(fcmToken)))
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            int status = response.statusCode();
            if (status / 100 == 2) return Result.SENT;
            if (tokenIsDead(status, response.body())) return Result.GONE;
            if (status == 401) forgetAccessToken();
            RelayServer.log("fcm-send-failed", Map.of("status", status));
            return Result.FAILED;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.FAILED;
        } catch (IOException | RuntimeException e) {
            RelayServer.log("fcm-send-failed", Map.of("error", e.getClass().getSimpleName()));
            return Result.FAILED;
        }
    }

    /** The whole notification: the token, the fixed text, high priority. No {@code data}. */
    private static String message(String fcmToken) {
        ObjectNode message = JSON.createObjectNode();
        message.put("token", fcmToken);
        ObjectNode notification = message.putObject("notification");
        notification.put("title", TITLE);
        notification.put("body", BODY);
        message.putObject("android").put("priority", "HIGH");
        ObjectNode root = JSON.createObjectNode();
        root.set("message", message);
        return root.toString();
    }

    /**
     * True only when FCM itself says this token is dead: an error with errorCode {@code UNREGISTERED}; a 404 whose
     * error status is {@code NOT_FOUND}; or a 400 with errorCode {@code INVALID_ARGUMENT} that points at
     * {@code message.token} (a field violation or the message). A bare 404 (a wrong base URL, a proxy) or any other
     * body says nothing about the token.
     */
    private static boolean tokenIsDead(int status, String body) {
        JsonNode error;
        try {
            error = JSON.readTree(body).path("error");
        } catch (IOException | RuntimeException e) {
            return false;               // not JSON: not an FCM verdict
        }
        if (!error.isObject()) return false;
        if (hasErrorCode(error, "UNREGISTERED")) return true;
        if (status == 404) return "NOT_FOUND".equals(error.path("status").asText());
        return status == 400 && hasErrorCode(error, "INVALID_ARGUMENT") && pointsAtToken(error);
    }

    private static boolean hasErrorCode(JsonNode error, String code) {
        for (JsonNode detail : error.path("details")) {
            if (code.equals(detail.path("errorCode").asText())) return true;
        }
        return false;
    }

    private static boolean pointsAtToken(JsonNode error) {
        if (error.path("message").asText("").contains("message.token")) return true;
        for (JsonNode detail : error.path("details")) {
            for (JsonNode violation : detail.path("fieldViolations")) {
                if (violation.path("field").asText("").contains("message.token")) return true;
            }
        }
        return false;
    }

    // --- access token ---

    private synchronized String accessToken() throws IOException, InterruptedException {
        Instant now = Instant.now();
        if (accessToken != null && now.isBefore(accessTokenUntil.minus(TOKEN_MARGIN))) return accessToken;
        accessToken = null;
        HttpRequest request = HttpRequest.newBuilder(tokenUri)
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=" + URLEncoder.encode(GRANT, StandardCharsets.UTF_8)
                        + "&assertion=" + URLEncoder.encode(jwt(now), StandardCharsets.UTF_8)))
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() / 100 != 2) {
            RelayServer.log("fcm-token-exchange-failed", Map.of("status", response.statusCode()));
            return null;
        }
        JsonNode answer = JSON.readTree(response.body());
        String token = answer.path("access_token").asText("");
        if (token.isEmpty()) {
            RelayServer.log("fcm-token-exchange-failed", Map.of("status", response.statusCode()));
            return null;
        }
        accessToken = token;
        accessTokenUntil = now.plusSeconds(answer.path("expires_in").asLong(0));
        return token;
    }

    private synchronized void forgetAccessToken() {
        accessToken = null;
    }

    /** A signed RS256 JWT asking for the messaging scope, valid for an hour. */
    private String jwt(Instant now) {
        ObjectNode header = JSON.createObjectNode();
        header.put("alg", "RS256");
        header.put("typ", "JWT");
        ObjectNode claims = JSON.createObjectNode();
        claims.put("iss", clientEmail);
        claims.put("scope", SCOPE);
        claims.put("aud", tokenUri.toString());
        claims.put("iat", now.getEpochSecond());
        claims.put("exp", now.plus(JWT_LIFETIME).getEpochSecond());
        String signing = base64(header.toString().getBytes(StandardCharsets.UTF_8)) + "."
                + base64(claims.toString().getBytes(StandardCharsets.UTF_8));
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(signing.getBytes(StandardCharsets.US_ASCII));
            return signing + "." + base64(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot sign", null);
        }
    }

    private static String base64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    // --- key file ---

    private static String field(JsonNode key, String name) {
        JsonNode value = key.path(name);
        if (!value.isTextual() || value.textValue().isBlank()) {
            throw new IllegalArgumentException("The FCM key file has no \"" + name + "\"");
        }
        return value.textValue();
    }

    /** A PKCS#8 PEM private key (what a Google service-account file holds). */
    private static PrivateKey parse(String pem) {
        try {
            String body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "")
                    .replaceAll("\\s", "");
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(body)));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("The FCM key file's \"private_key\" is not a PKCS#8 RSA key");
        }
    }

    private static IllegalArgumentException notAKey() {
        return new IllegalArgumentException("The FCM key file is not a service-account JSON file");
    }
}
