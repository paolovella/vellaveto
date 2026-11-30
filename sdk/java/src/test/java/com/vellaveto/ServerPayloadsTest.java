package com.vellaveto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Responses and requests in the shapes a real server uses.
 *
 * <p>The response bodies were captured from a running {@code vellaveto serve --config
 * examples/default.toml}. No test in this suite fed the client a server payload before, which is
 * how {@code listPendingApprovals} threw on every real call and {@code validateConfig} /
 * {@code diffConfigs} were refused with 422 while the suite stayed green.
 */
class ServerPayloadsTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String REAL_APPROVALS = "{\"approvals\":[{\"action\":{\"function\":\"exec\","
            + "\"parameters\":{\"command\":\"rm -rf /\"},\"tool\":\"shell\"},\"id\":\"bfe9c21e-8127-486f-a2ee-51b1367bcc2e\","
            + "\"reason\":\"Parameter 'command' matches constraint\",\"status\":\"Pending\"}],"
            + "\"count\":1,\"total\":1,\"truncated\":false}";

    private HttpServer server;
    private final AtomicReference<String> lastBody = new AtomicReference<>();

    private VellavetoClient serve(String responseBody) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });
        server.start();
        return VellavetoClient.builder("http://127.0.0.1:" + server.getAddress().getPort()).build();
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void test_list_pending_approvals_unwraps_the_servers_response() throws Exception {
        List<Map<String, Object>> got = serve(REAL_APPROVALS).listPendingApprovals();
        assertEquals(1, got.size());
        assertEquals("bfe9c21e-8127-486f-a2ee-51b1367bcc2e", got.get(0).get("id"));
    }

    @Test
    void test_list_pending_approvals_still_accepts_a_bare_list() throws Exception {
        assertEquals(1, serve("[{\"id\":\"a\"}]").listPendingApprovals().size());
    }

    @Test
    void test_list_pending_approvals_refuses_an_unknown_shape() throws Exception {
        VellavetoClient c = serve("{\"items\":[]}");
        assertThrows(VellavetoException.class, c::listPendingApprovals);
    }

    private static final String TOML = "[[policies]]\nname = \"x\"\n";

    private JsonNode sent() throws IOException {
        return MAPPER.readTree(lastBody.get());
    }

    @Test
    void test_validate_config_sends_toml_text() throws Exception {
        serve("{\"valid\":true}").validateConfig(TOML, true);
        JsonNode body = sent();
        assertTrue(body.get("config").isTextual(), "config must be a JSON string: " + body);
        assertEquals(TOML, body.get("config").asText());
    }

    @Test
    void test_diff_configs_sends_toml_text() throws Exception {
        serve("{\"added\":[]}").diffConfigs(TOML, "");
        JsonNode body = sent();
        assertEquals(TOML, body.get("before").asText());
        assertTrue(body.get("after").isTextual());
    }

    @Test
    void test_batch_evaluate_sends_toml_text_or_nothing() throws Exception {
        VellavetoClient c = serve("{\"results\":[]}");
        List<Action> actions = Collections.singletonList(Action.builder("file").function("read").build());
        c.batchEvaluate(actions, TOML);
        assertEquals(TOML, sent().get("policy_config").asText());
        c.batchEvaluate(actions, null);
        assertTrue(!sent().has("policy_config"), "null policyConfig was sent: " + lastBody.get());
    }
}
