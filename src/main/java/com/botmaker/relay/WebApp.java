// SPDX-FileCopyrightText: 2026 LiQiyeDev
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.botmaker.relay;

import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.util.Callback;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Serves the Pilot web build from a directory ({@code RELAY_WEB_DIR}). Two routes only: {@code GET /p/<pcId>} gives
 * {@code index.html} (the page reads the pairing key from its own {@code #} fragment, which a browser never sends),
 * and {@code GET /p/assets/<file>} gives a file under the directory. Everything else under {@code /p} is a 404.
 *
 * <p>A file is served only when its real path (symlinks resolved) is still inside the directory; a path with a
 * {@code ..} segment, a backslash or a NUL is refused before the disk is touched. Every response, errors included,
 * carries headers that stop the page and the link from leaking: no referrer, no sniffing, a content policy that only
 * allows the relay's own origin, no framing.
 */
final class WebApp {

    static final String CSP = "default-src 'self'; connect-src 'self'; img-src 'self' blob: data:; "
            + "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";

    private static final String ASSETS = "/p/assets/";
    private static final String PAGE = "/p/";
    private static final Pattern ID = Pattern.compile("[a-z2-7]{26}");
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);
    private static final Map<String, String> TYPES = Map.ofEntries(
            Map.entry("html", "text/html; charset=utf-8"),
            Map.entry("js", "text/javascript; charset=utf-8"),
            Map.entry("mjs", "text/javascript; charset=utf-8"),
            Map.entry("css", "text/css; charset=utf-8"),
            Map.entry("json", "application/json"),
            Map.entry("webmanifest", "application/manifest+json"),
            Map.entry("map", "application/json"),
            Map.entry("txt", "text/plain; charset=utf-8"),
            Map.entry("svg", "image/svg+xml"),
            Map.entry("png", "image/png"),
            Map.entry("jpg", "image/jpeg"),
            Map.entry("jpeg", "image/jpeg"),
            Map.entry("webp", "image/webp"),
            Map.entry("gif", "image/gif"),
            Map.entry("ico", "image/x-icon"),
            Map.entry("woff", "font/woff"),
            Map.entry("woff2", "font/woff2"),
            Map.entry("wasm", "application/wasm"));

    /** The real path of the web directory, or null when the web app is off. */
    private final Path root;

    /** A web app over {@code webDir}, or an off one (every {@code /p/*} is a 404) when it is null. */
    WebApp(Path webDir) {
        if (webDir == null) {
            root = null;
            return;
        }
        try {
            root = webDir.toRealPath();
        } catch (IOException e) {
            throw new IllegalArgumentException("RELAY_WEB_DIR is not readable: " + webDir);
        }
        if (!Files.isDirectory(root)) {
            throw new IllegalArgumentException("RELAY_WEB_DIR is not a directory: " + webDir);
        }
    }

    boolean enabled() {
        return root != null;
    }

    /** True when the directory holds a regular {@code index.html} that stays inside it. */
    boolean hasIndex() {
        return root != null && inside("index.html") != null;
    }

    /** True for the paths this class owns: {@code /p} and everything under {@code /p/}. */
    static boolean owns(String path) {
        return "/p".equals(path) || path.startsWith(PAGE);
    }

    void handle(Request request, Response response, Callback callback) {
        securityHeaders(response);
        String method = request.getMethod();
        boolean head = "HEAD".equals(method);
        if (root == null) {
            send(response, callback, HttpStatus.NOT_FOUND_404, null, null, false);
            return;
        }
        if (!"GET".equals(method) && !head) {
            response.getHeaders().put(HttpHeader.ALLOW, "GET, HEAD");
            send(response, callback, HttpStatus.METHOD_NOT_ALLOWED_405, null, null, false);
            return;
        }
        String path = request.getHttpURI().getDecodedPath();
        Path file = null;
        String cache = null;
        String type = null;
        if (path != null && path.startsWith(ASSETS) && safe(path.substring(ASSETS.length()))) {
            file = inside("assets/" + path.substring(ASSETS.length()));
            cache = "public, max-age=31536000, immutable";
            type = typeOf(path);
        } else if (path != null && path.startsWith(PAGE) && ID.matcher(path.substring(PAGE.length())).matches()) {
            file = inside("index.html");
            cache = "no-cache";
            type = TYPES.get("html");
        }
        byte[] body = null;
        if (file != null) {
            try {
                body = Files.readAllBytes(file);
            } catch (IOException e) {
                file = null;
            }
        }
        if (file == null) {
            send(response, callback, HttpStatus.NOT_FOUND_404, null, null, head);
            return;
        }
        response.getHeaders().put(HttpHeader.CACHE_CONTROL, cache);
        send(response, callback, HttpStatus.OK_200, type, body, head);
    }

    /** The headers every web response carries: nothing may leak the pairing link's fragment, nothing may frame it. */
    private static void securityHeaders(Response response) {
        response.getHeaders().put("Referrer-Policy", "no-referrer");
        response.getHeaders().put("X-Content-Type-Options", "nosniff");
        response.getHeaders().put("Content-Security-Policy", CSP);
        response.getHeaders().put("X-Frame-Options", "DENY");
    }

    private static void send(Response response, Callback callback, int status, String type, byte[] body,
                             boolean head) {
        response.setStatus(status);
        if (type != null) response.getHeaders().put(HttpHeader.CONTENT_TYPE, type);
        byte[] content = body == null ? new byte[0] : body;
        response.getHeaders().put(HttpHeader.CONTENT_LENGTH, content.length);
        response.write(true, head || content.length == 0 ? EMPTY.duplicate() : ByteBuffer.wrap(content), callback);
    }

    /** A relative path with no empty segment, no segment starting with a dot, and no backslash or NUL. */
    private static boolean safe(String relative) {
        if (relative.isEmpty() || relative.indexOf('\\') >= 0 || relative.indexOf('\0') >= 0) return false;
        for (String segment : relative.split("/", -1)) {
            if (segment.isEmpty() || segment.startsWith(".")) return false;
        }
        return true;
    }

    /** The regular file at {@code relative} under the root, with symlinks resolved and still inside; else null. */
    private Path inside(String relative) {
        try {
            Path real = root.resolve(relative).toRealPath();
            return real.startsWith(root) && Files.isRegularFile(real) ? real : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String typeOf(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1);
        int dot = name.lastIndexOf('.');
        String extension = dot < 0 ? "" : name.substring(dot + 1).toLowerCase(Locale.ROOT);
        return TYPES.getOrDefault(extension, "application/octet-stream");
    }
}
