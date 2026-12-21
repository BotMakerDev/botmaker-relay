// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import com.botmaker.relay.store.MemoryStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebAppTest {

    private static final String INDEX = "<!doctype html><title>Pilot</title>";
    private static final String SECRET = "TOP-SECRET-OUTSIDE-THE-WEB-DIR";
    private static final String CSP = "default-src 'self'; connect-src 'self'; img-src 'self' blob: data:; "
            + "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";

    @TempDir
    Path temp;

    private Path web;
    private RelayServer server;
    private final HttpClient http = HttpClient.newHttpClient();
    private final String pcId = Ids.pcId();

    @BeforeEach
    void fixture() throws Exception {
        web = Files.createDirectories(temp.resolve("web"));
        Files.writeString(web.resolve("index.html"), INDEX);
        Files.createDirectories(web.resolve("assets/sub"));
        Files.writeString(web.resolve("assets/app.js"), "console.log('pilot');");
        Files.writeString(web.resolve("assets/style.css"), "body{margin:0}");
        Files.writeString(web.resolve("assets/sub/deep.json"), "{}");
        Files.writeString(temp.resolve("secret.txt"), SECRET);
        server = start(web);
    }

    @AfterEach
    void stop() throws Exception {
        http.close();
        if (server != null) server.close();
    }

    private static RelayServer start(Path webDir) throws Exception {
        RelayConfig config = new RelayConfig(0, "u", "u", Path.of("/p"), null, 150, "127.0.0.1", webDir);
        RelayServer started = new RelayServer(config, new MemoryStore(Clock.systemUTC()));
        started.start();
        return started;
    }

    private HttpResponse<String> send(String method, String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + path))
                .method(method, HttpRequest.BodyPublishers.noBody()).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** Sends the request line as written (no client-side normalisation) and returns the status and the whole reply. */
    private Raw raw(String target) throws Exception {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port())) {
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();
            out.write(("GET " + target + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try (InputStream in = socket.getInputStream()) {
                in.transferTo(all);
            }
            String text = all.toString(StandardCharsets.ISO_8859_1);
            int space = text.indexOf(' ');
            return new Raw(Integer.parseInt(text.substring(space + 1, space + 4)), text);
        }
    }

    private record Raw(int status, String text) {
    }

    private static void assertSecurityHeaders(HttpResponse<?> response) {
        assertEquals("no-referrer", response.headers().firstValue("Referrer-Policy").orElse(null));
        assertEquals("nosniff", response.headers().firstValue("X-Content-Type-Options").orElse(null));
        assertEquals(CSP, response.headers().firstValue("Content-Security-Policy").orElse(null));
        assertEquals("DENY", response.headers().firstValue("X-Frame-Options").orElse(null));
    }

    @Test
    void servesPilotWebApp() throws Exception {
        HttpResponse<String> index = send("GET", "/p/" + pcId);
        assertEquals(200, index.statusCode());
        assertEquals("text/html; charset=utf-8", index.headers().firstValue("Content-Type").orElse(null));
        assertEquals("no-cache", index.headers().firstValue("Cache-Control").orElse(null));
        assertEquals(INDEX, index.body());
    }

    @Test
    void servesAssetsWithTheirTypeAndLongCache() throws Exception {
        HttpResponse<String> js = send("GET", "/p/assets/app.js");
        assertEquals(200, js.statusCode());
        assertTrue(js.headers().firstValue("Content-Type").orElse("").startsWith("text/javascript"));
        assertEquals("public, max-age=31536000, immutable", js.headers().firstValue("Cache-Control").orElse(null));
        assertEquals("console.log('pilot');", js.body());

        HttpResponse<String> css = send("GET", "/p/assets/style.css");
        assertEquals(200, css.statusCode());
        assertTrue(css.headers().firstValue("Content-Type").orElse("").startsWith("text/css"));

        HttpResponse<String> deep = send("GET", "/p/assets/sub/deep.json");
        assertEquals(200, deep.statusCode());
        assertTrue(deep.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));
    }

    @Test
    void headAnswersHeadersWithoutBody() throws Exception {
        HttpResponse<String> head = send("HEAD", "/p/" + pcId);
        assertEquals(200, head.statusCode());
        assertEquals("", head.body());
        assertEquals(String.valueOf(INDEX.length()), head.headers().firstValue("Content-Length").orElse(null));
        assertSecurityHeaders(head);
        assertEquals(200, send("HEAD", "/p/assets/app.js").statusCode());
    }

    @Test
    void unknownPathsAre404() throws Exception {
        List<String> paths = List.of(
                "/p", "/p/", "/p/short", "/p/" + pcId.toUpperCase(), "/p/" + pcId.substring(1),
                "/p/" + pcId + "x", "/p/" + pcId + "/", "/p/" + pcId + "/more", "/p/index.html",
                "/p/assets", "/p/assets/missing.js", "/p/assets/sub/missing.js", "/px/" + pcId, "/p" + pcId);
        for (String path : paths) {
            assertEquals(404, send("GET", path).statusCode(), path);
        }
    }

    @Test
    void noDirectoryListing() throws Exception {
        assertEquals(404, send("GET", "/p/assets/").statusCode());
        assertEquals(404, send("GET", "/p/assets/sub").statusCode());
        assertEquals(404, send("GET", "/p/assets/sub/").statusCode());
    }

    @Test
    void noTraversalOutOfTheWebDir() throws Exception {
        List<String> targets = List.of(
                "/p/assets/../../secret.txt",
                "/p/assets/../index.html",
                "/p/assets/%2e%2e/%2e%2e/secret.txt",
                "/p/assets/%2E%2E/%2E%2E/secret.txt",
                "/p/assets/..%2f..%2fsecret.txt",
                "/p/assets/%2e%2e%2f%2e%2e%2fsecret.txt",
                "/p/assets/..%5c..%5csecret.txt",
                "/p/assets/..\\..\\secret.txt",
                "/p/assets/sub/../../../secret.txt",
                "/p/assets//" + temp.resolve("secret.txt"),
                "/p/assets/%2f" + temp.resolve("secret.txt").toString().substring(1),
                "/p/assets/.%00./secret.txt",
                "/p/assets/app.js%00.html",
                "/p/assets/..;/..;/secret.txt");
        for (String target : targets) {
            Raw reply = raw(target);
            assertFalse(reply.text().contains(SECRET), target);
            assertTrue(reply.status() == 404 || reply.status() == 400, target + " -> " + reply.status());
        }
    }

    @Test
    void noSymlinkOutOfTheWebDir() throws Exception {
        Files.createSymbolicLink(web.resolve("assets/link.txt"), temp.resolve("secret.txt"));
        Files.createSymbolicLink(web.resolve("assets/linkdir"), temp);
        HttpResponse<String> file = send("GET", "/p/assets/link.txt");
        assertEquals(404, file.statusCode());
        assertFalse(file.body().contains(SECRET));
        HttpResponse<String> dir = send("GET", "/p/assets/linkdir/secret.txt");
        assertEquals(404, dir.statusCode());
        assertFalse(dir.body().contains(SECRET));
    }

    @Test
    void indexSymlinkOutIsNotServed() throws Exception {
        Files.delete(web.resolve("index.html"));
        Files.createSymbolicLink(web.resolve("index.html"), temp.resolve("secret.txt"));
        HttpResponse<String> index = send("GET", "/p/" + pcId);
        assertEquals(404, index.statusCode());
        assertFalse(index.body().contains(SECRET));
    }

    @Test
    void onlyGetAndHead() throws Exception {
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            HttpResponse<String> response = send(method, "/p/" + pcId);
            assertEquals(405, response.statusCode(), method);
            assertEquals("GET, HEAD", response.headers().firstValue("Allow").orElse(null));
            assertSecurityHeaders(response);
            assertEquals(405, send(method, "/p/assets/app.js").statusCode(), method);
        }
    }

    @Test
    void securityHeadersOnEveryWebResponse() throws Exception {
        assertSecurityHeaders(send("GET", "/p/" + pcId));
        assertSecurityHeaders(send("GET", "/p/assets/app.js"));
        assertSecurityHeaders(send("GET", "/p/assets/missing.js"));
        assertSecurityHeaders(send("GET", "/p/nope"));
        assertSecurityHeaders(send("GET", "/p/assets/"));
    }

    @Test
    void otherRoutesAreUntouched() throws Exception {
        HttpResponse<String> health = send("GET", "/health");
        assertEquals(200, health.statusCode());
        assertTrue(health.body().startsWith("{\"ok\":true,\"v\":1,"), health.body());
        assertEquals(404, send("GET", "/nothing").statusCode());
    }

    @Test
    void withoutWebDirTheWebAppIs404() throws Exception {
        server.close();
        server = start(null);
        assertEquals(404, send("GET", "/p/" + pcId).statusCode());
        assertEquals(404, send("GET", "/p/assets/app.js").statusCode());
        assertEquals(200, send("GET", "/health").statusCode());
    }

    @Test
    void aWebDirThatIsNotADirectoryStopsTheStart() throws Exception {
        server.close();
        server = null;
        assertThrows(IllegalArgumentException.class, () -> start(temp.resolve("missing")));
        assertThrows(IllegalArgumentException.class, () -> start(temp.resolve("secret.txt")));
    }

    @Test
    void noDotfilesAreServed() throws Exception {
        Files.writeString(web.resolve("assets/.hidden"), SECRET);
        Files.createDirectories(web.resolve("assets/.git"));
        Files.writeString(web.resolve("assets/.git/config"), SECRET);
        Files.createDirectories(web.resolve("assets/sub/.cache"));
        Files.writeString(web.resolve("assets/sub/.cache/x.js"), SECRET);
        Files.writeString(web.resolve("assets/sub/.dot.js"), SECRET);
        for (String path : List.of("/p/assets/.hidden", "/p/assets/.git/config", "/p/assets/sub/.cache/x.js",
                "/p/assets/sub/.dot.js", "/p/assets/.", "/p/assets/..")) {
            HttpResponse<String> response = send("GET", path);
            assertEquals(404, response.statusCode(), path);
            assertFalse(response.body().contains(SECRET), path);
        }
        assertEquals(200, send("GET", "/p/assets/app.js").statusCode());
    }

    /** Starts and stops a relay on {@code webDir} with stdout captured, and returns what it logged. */
    private static String captureLog(Path webDir) throws Exception {
        java.io.PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            start(webDir).close();
        } finally {
            System.setOut(original);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }

    @Test
    void logsWhetherTheWebAppIsServed() throws Exception {
        server.close();
        server = null;
        String enabled = captureLog(web);
        assertTrue(enabled.contains("\"event\":\"web-enabled\""), enabled);
        assertFalse(enabled.contains("web-empty"), enabled);

        Path empty = Files.createDirectories(temp.resolve("empty"));
        String noIndex = captureLog(empty);
        assertEquals(1, noIndex.split("\"event\":\"web-empty\"", -1).length - 1, noIndex);
        assertTrue(noIndex.contains("\"reason\":\"index.html missing in RELAY_WEB_DIR\""), noIndex);
        assertFalse(noIndex.contains("web-enabled"), noIndex);

        Files.createDirectories(empty.resolve("index.html"));
        assertTrue(captureLog(empty).contains("web-empty"), "a directory is not an index");

        String off = captureLog(null);
        assertTrue(off.contains("\"event\":\"web-disabled\""), off);
    }

    @Test
    void configReadsWebDirFromEnv() {
        Map<String, String> env = Map.of("RELAY_DB_URL", "u", "RELAY_DB_USER", "v", "RELAY_DB_PASSWORD_FILE", "/p");
        assertEquals(null, RelayConfig.fromEnv(env).webDir());
        RelayConfig with = RelayConfig.fromEnv(Map.of("RELAY_DB_URL", "u", "RELAY_DB_USER", "v",
                "RELAY_DB_PASSWORD_FILE", "/p", "RELAY_WEB_DIR", "/srv/web"));
        assertEquals(Path.of("/srv/web"), with.webDir());
    }
}
