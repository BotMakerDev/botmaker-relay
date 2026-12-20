// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay.push;

import com.botmaker.relay.push.PushSender.Result;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link FcmSender} against a fake token endpoint and a fake FCM, both on 127.0.0.1. The key is made for the test. */
class FcmSenderTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PROJECT = "proj-1";
    private static final String EMAIL = "relay@proj-1.iam.gserviceaccount.com";
    private static final String SEND_PATH = "/v1/projects/" + PROJECT + "/messages:send";

    @TempDir
    Path dir;

    private HttpServer server;
    private KeyPair pair;
    private Path keyFile;
    private FcmSender sender;

    private final AtomicInteger exchanges = new AtomicInteger();
    private final AtomicInteger tokenStatus = new AtomicInteger(200);
    private final AtomicInteger expiresIn = new AtomicInteger(3600);
    private final AtomicInteger fcmStatus = new AtomicInteger(200);
    private final AtomicReference<String> fcmBody = new AtomicReference<>("{}");
    private final List<String> forms = new CopyOnWriteArrayList<>();
    private final List<String> posted = new CopyOnWriteArrayList<>();
    private final List<String> authorizations = new CopyOnWriteArrayList<>();
    private final List<String> contentTypes = new CopyOnWriteArrayList<>();

    @BeforeEach
    void start() throws Exception {
        pair = generate();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/token", exchange -> {
            forms.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            int n = exchanges.incrementAndGet();
            if (tokenStatus.get() != 200) {
                reply(exchange, tokenStatus.get(), "{\"error\":\"nope\"}");
            } else {
                reply(exchange, 200, "{\"access_token\":\"at-" + n + "\",\"expires_in\":" + expiresIn.get()
                        + ",\"token_type\":\"Bearer\"}");
            }
        });
        server.createContext("/v1", exchange -> {
            posted.add(exchange.getRequestURI().getPath() + "\n"
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
            contentTypes.add(exchange.getRequestHeaders().getFirst("Content-Type"));
            reply(exchange, fcmStatus.get(), fcmBody.get());
        });
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        keyFile = dir.resolve("key.json");
        writeKey(keyFile, pem(pair), base + "/token");
        sender = new FcmSender(keyFile, URI.create(base));
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void fcmBodyHasNoContent() throws Exception {
        assertEquals(Result.SENT, sender.send("device-token-1"));

        assertEquals(1, posted.size());
        String[] request = posted.getFirst().split("\n", 2);
        assertEquals(SEND_PATH, request[0]);
        JsonNode expected = JSON.readTree("""
                {"message":{"token":"device-token-1",
                 "notification":{"title":"BotMaker Pilot","body":"A run is waiting for you."},
                 "android":{"priority":"HIGH"}}}""");
        assertEquals(expected, JSON.readTree(request[1]), "exactly the fixed text, no data");
        assertEquals("Bearer at-1", authorizations.getFirst());
        assertTrue(contentTypes.getFirst().startsWith("application/json"), contentTypes.getFirst());
    }

    @Test
    void jwtIsSignedWithTheKeyAndAsksForMessaging() throws Exception {
        sender.send("t");

        Map<String, String> form = form(forms.getFirst());
        assertEquals("urn:ietf:params:oauth:grant-type:jwt-bearer", form.get("grant_type"));
        String[] parts = form.get("assertion").split("\\.");
        assertEquals(3, parts.length);
        JsonNode header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
        JsonNode claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        assertEquals("RS256", header.get("alg").asText());
        assertEquals(EMAIL, claims.get("iss").asText());
        assertEquals("https://www.googleapis.com/auth/firebase.messaging", claims.get("scope").asText());
        assertEquals("http://127.0.0.1:" + server.getAddress().getPort() + "/token", claims.get("aud").asText());
        assertEquals(3600, claims.get("exp").asLong() - claims.get("iat").asLong());
        Signature check = Signature.getInstance("SHA256withRSA");
        check.initVerify(pair.getPublic());
        check.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertTrue(check.verify(Base64.getUrlDecoder().decode(parts[2])), "signature");
    }

    @Test
    void accessTokenIsCached() {
        sender.send("t1");
        sender.send("t2");
        assertEquals(1, exchanges.get());
        assertEquals(List.of("Bearer at-1", "Bearer at-1"), authorizations);
    }

    @Test
    void accessTokenNearExpiryIsExchangedAgain() {
        expiresIn.set(59);                 // inside the 60 s margin: never kept
        sender.send("t1");
        sender.send("t2");
        assertEquals(2, exchanges.get());
        assertEquals(List.of("Bearer at-1", "Bearer at-2"), authorizations);
    }

    @Test
    void failedExchangeIsFailedAndRetried() {
        tokenStatus.set(500);
        assertEquals(Result.FAILED, sender.send("t"));
        assertEquals(0, posted.size(), "nothing posted without an access token");
        tokenStatus.set(200);
        assertEquals(Result.SENT, sender.send("t"));
        assertEquals(2, exchanges.get());
    }

    @Test
    void statusesMapToResults() {
        fcmStatus.set(200);
        assertEquals(Result.SENT, sender.send("t"));
        fcmStatus.set(204);
        assertEquals(Result.SENT, sender.send("t"));

        fcmStatus.set(404);
        fcmBody.set("{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\"}}");
        assertEquals(Result.FAILED, sender.send("t"), "404 alone is not a verdict");

        fcmStatus.set(400);
        fcmBody.set("""
                {"error":{"code":400,"status":"INVALID_ARGUMENT","details":[
                 {"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}""");
        assertEquals(Result.GONE, sender.send("t"));

        fcmBody.set("{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"details\":[]}}");
        assertEquals(Result.FAILED, sender.send("t"));

        fcmStatus.set(500);
        fcmBody.set("not json");
        assertEquals(Result.FAILED, sender.send("t"));

        fcmStatus.set(429);
        assertEquals(Result.FAILED, sender.send("t"));
    }

    @Test
    void bareNotFoundIsNotGone() {
        // A wrong base URL or a proxy answers 404 too: that says nothing about the token.
        fcmStatus.set(404);
        fcmBody.set("");
        assertEquals(Result.FAILED, sender.send("t"));
        fcmBody.set("<html>404 Not Found</html>");
        assertEquals(Result.FAILED, sender.send("t"));
        fcmBody.set("{\"message\":\"no such route\"}");
        assertEquals(Result.FAILED, sender.send("t"));
        fcmBody.set("{\"error\":{\"code\":404,\"status\":\"SOMETHING_ELSE\"}}");
        assertEquals(Result.FAILED, sender.send("t"));
    }

    @Test
    void notFoundWithoutUnregisteredIsFailed() {
        // A wrong project id also answers 404 NOT_FOUND in FCM's own error shape: not a verdict on the token.
        fcmStatus.set(404);
        fcmBody.set("{\"error\":{\"code\":404,\"message\":\"Requested entity was not found.\",\"status\":\"NOT_FOUND\"}}");
        assertEquals(Result.FAILED, sender.send("t"));
        fcmBody.set(errorWith("NOT_FOUND", "SOMETHING_ELSE", ""));
        assertEquals(Result.FAILED, sender.send("t"));
        fcmBody.set(errorWith("NOT_FOUND", "UNREGISTERED", ""));
        assertEquals(Result.GONE, sender.send("t"));
    }

    @Test
    void unregisteredIsGoneWhateverTheStatus() {
        fcmStatus.set(404);
        fcmBody.set(errorWith("NOT_FOUND", "UNREGISTERED", ""));
        assertEquals(Result.GONE, sender.send("t"));
        fcmStatus.set(410);
        assertEquals(Result.GONE, sender.send("t"));
    }

    @Test
    void invalidArgumentIsGoneOnlyWhenItPointsAtTheToken() {
        fcmStatus.set(400);
        String badToken = """
                {"@type":"type.googleapis.com/google.rpc.BadRequest",
                 "fieldViolations":[{"field":"message.token","description":"Invalid registration token"}]}""";
        fcmBody.set(errorWith("INVALID_ARGUMENT", "INVALID_ARGUMENT", badToken));
        assertEquals(Result.GONE, sender.send("t"), "a field violation on message.token");

        fcmBody.set("{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\","
                + "\"message\":\"Invalid value at 'message.token' (TYPE_STRING)\","
                + "\"details\":[{\"errorCode\":\"INVALID_ARGUMENT\"}]}}");
        assertEquals(Result.GONE, sender.send("t"), "a message naming message.token");

        String otherField = """
                {"@type":"type.googleapis.com/google.rpc.BadRequest",
                 "fieldViolations":[{"field":"message.android.priority","description":"bad"}]}""";
        fcmBody.set(errorWith("INVALID_ARGUMENT", "INVALID_ARGUMENT", otherField));
        assertEquals(Result.FAILED, sender.send("t"), "a field violation elsewhere");

        fcmBody.set(errorWith("INVALID_ARGUMENT", "INVALID_ARGUMENT", ""));
        assertEquals(Result.FAILED, sender.send("t"), "no pointer at all");

        fcmBody.set(errorWith("INVALID_ARGUMENT", "OTHER", badToken));
        assertEquals(Result.FAILED, sender.send("t"), "not an INVALID_ARGUMENT error code");

        fcmStatus.set(403);
        fcmBody.set(errorWith("INVALID_ARGUMENT", "INVALID_ARGUMENT", badToken));
        assertEquals(Result.FAILED, sender.send("t"), "only a 400");
    }

    @Test
    void unauthorizedDropsTheCachedAccessToken() {
        sender.send("t");
        fcmStatus.set(401);
        assertEquals(Result.FAILED, sender.send("t"));
        fcmStatus.set(200);
        assertEquals(Result.SENT, sender.send("t"));
        assertEquals(2, exchanges.get(), "a 401 means the token is bad: exchange again");
    }

    @Test
    void unreachableServerIsFailed() {
        server.stop(0);
        assertEquals(Result.FAILED, sender.send("t"));
    }

    @Test
    void notAKeyFileIsRefusedWithoutEchoingIt() throws Exception {
        Path bad = dir.resolve("bad.json");
        Files.writeString(bad, "{\"private_key\":\"SECRET-LOOKING-TEXT\"");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> new FcmSender(bad));
        assertTrue(!String.valueOf(e.getMessage()).contains("SECRET-LOOKING-TEXT"), e.getMessage());
        assertEquals(null, e.getCause(), "a parser's message can quote the file");

        Path missingField = dir.resolve("missing.json");
        writeKey(missingField, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "http://x/token");
        assertThrows(IllegalArgumentException.class, () -> new FcmSender(missingField));

        ObjectNode noProject = (ObjectNode) JSON.readTree(Files.readString(keyFile));
        noProject.remove("project_id");
        Path noProjectFile = dir.resolve("noproject.json");
        Files.writeString(noProjectFile, noProject.toString());
        assertThrows(IllegalArgumentException.class, () -> new FcmSender(noProjectFile));
    }

    // --- helpers ---

    /** An FCM error body: {@code status}, an FcmError detail with {@code errorCode}, and one more detail verbatim. */
    private static String errorWith(String status, String errorCode, String otherDetail) {
        String details = "{\"@type\":\"type.googleapis.com/google.firebase.fcm.v1.FcmError\",\"errorCode\":\""
                + errorCode + "\"}" + (otherDetail.isEmpty() ? "" : "," + otherDetail);
        return "{\"error\":{\"code\":400,\"status\":\"" + status + "\",\"details\":[" + details + "]}}";
    }

    private static KeyPair generate() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static String pem(KeyPair pair) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(pair.getPrivate().getEncoded());
        return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
    }

    private static void writeKey(Path file, String privateKey, String tokenUri) throws IOException {
        ObjectNode key = JSON.createObjectNode();
        key.put("type", "service_account");
        key.put("project_id", PROJECT);
        key.put("client_email", EMAIL);
        key.put("private_key", privateKey);
        key.put("token_uri", tokenUri);
        Files.writeString(file, key.toString());
    }

    private static Map<String, String> form(String body) {
        Map<String, String> out = new java.util.HashMap<>();
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return out;
    }

    private static void reply(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        if (status == 204) {
            exchange.sendResponseHeaders(status, -1);
        } else {
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
        exchange.close();
    }
}
