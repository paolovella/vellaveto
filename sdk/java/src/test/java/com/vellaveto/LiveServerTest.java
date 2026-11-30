package com.vellaveto;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Contract tests against a real Vellaveto server.
 *
 * <p>Every other test in this suite exercises the client without the server, so it can only show
 * that the client agrees with itself. That is how {@code listPendingApprovals} threw on every real
 * call and {@code validateConfig}/{@code diffConfigs} were refused with 422 while the suite stayed
 * green.
 *
 * <p>These drive the client against a running server with the expectations in
 * {@code sdk/contract/live-cases.json}, which the Python, Go and TypeScript SDKs read too. CI starts
 * the server in the {@code sdk-live-contract} workflow.
 *
 * <p>Set {@code VELLAVETO_LIVE_URL} (and {@code VELLAVETO_API_KEY}) to run them. Without it they
 * skip, unless {@code VELLAVETO_LIVE_REQUIRED=1}, in which case they fail.
 */
class LiveServerTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String LIVE_URL = System.getenv().getOrDefault("VELLAVETO_LIVE_URL", "");
    private static final boolean REQUIRED = "1".equals(System.getenv("VELLAVETO_LIVE_REQUIRED"));

    private static JsonNode cases;
    private static VellavetoClient client;

    @BeforeAll
    static void connect() throws Exception {
        if (LIVE_URL.isEmpty()) {
            if (REQUIRED) {
                fail("VELLAVETO_LIVE_REQUIRED=1 but VELLAVETO_LIVE_URL is not set");
            }
            assumeTrue(false, "VELLAVETO_LIVE_URL not set");
        }
        Path path = Paths.get("..", "contract", "live-cases.json");
        cases = MAPPER.readTree(path.toFile());
        VellavetoClient.Builder b = VellavetoClient.builder(LIVE_URL);
        String key = System.getenv("VELLAVETO_API_KEY");
        if (key != null && !key.isEmpty()) {
            b.apiKey(key);
        }
        client = b.build();
        // Unreachable is a failure here, never a skip.
        assertEquals("ok", client.health().get("status"));
    }

    private static Action action(JsonNode a) {
        Map<String, Object> params = MAPPER.convertValue(a.get("parameters"),
                new TypeReference<Map<String, Object>>() {});
        return Action.builder(a.get("tool").asText()).function(a.get("function").asText())
                .parameters(params).build();
    }

    private static Verdict verdict(String wire) {
        switch (wire) {
            case "allow": return Verdict.ALLOW;
            case "deny": return Verdict.DENY;
            case "require_approval": return Verdict.REQUIRE_APPROVAL;
            default: throw new IllegalArgumentException("unknown verdict in live-cases.json: " + wire);
        }
    }

    @TestFactory
    List<DynamicTest> evaluate() {
        List<DynamicTest> out = new ArrayList<>();
        for (JsonNode c : cases.get("evaluate")) {
            out.add(DynamicTest.dynamicTest(c.get("name").asText(), () -> {
                EvaluationContext ctx = null;
                JsonNode jc = c.get("context");
                if (jc != null) {
                    ctx = new EvaluationContext(null, jc.path("agent_id").asText(null),
                            jc.path("tenant_id").asText(null), null, null);
                }
                EvaluationResult r = client.evaluate(action(c.get("action")), ctx, false);
                assertEquals(verdict(c.get("verdict").asText()), r.getVerdict());
                if (c.has("reason_contains")) {
                    assertNotNull(r.getReason());
                    assertTrue(r.getReason().contains(c.get("reason_contains").asText()), r.getReason());
                }
                if (c.path("approval_id").asBoolean(false)) {
                    assertNotNull(r.getApprovalId());
                }
            }));
        }
        return out;
    }

    // simulate() and batchEvaluate() return the server's JSON untouched, so the
    // verdict is the externally tagged form: "Allow" or {"Deny": {...}}.
    private static String variant(Object v) {
        if (v instanceof String) {
            return (String) v;
        }
        if (v instanceof Map && ((Map<?, ?>) v).size() == 1) {
            return String.valueOf(((Map<?, ?>) v).keySet().iterator().next());
        }
        throw new AssertionError("not an externally tagged verdict: " + v);
    }

    private static String tag(String wire) {
        switch (wire) {
            case "allow": return "Allow";
            case "deny": return "Deny";
            case "require_approval": return "RequireApproval";
            default: throw new IllegalArgumentException(wire);
        }
    }

    @TestFactory
    List<DynamicTest> simulate() {
        List<DynamicTest> out = new ArrayList<>();
        for (JsonNode c : cases.get("simulate")) {
            out.add(DynamicTest.dynamicTest(c.get("name").asText(), () -> {
                Map<String, Object> r = client.simulate(action(c.get("action")), null);
                assertEquals(tag(c.get("verdict").asText()), variant(r.get("verdict")));
            }));
        }
        return out;
    }

    @Test
    void batch_evaluate() throws Exception {
        List<Action> actions = new ArrayList<>();
        for (JsonNode a : cases.get("batch").get("actions")) {
            actions.add(action(a));
        }
        Map<String, Object> r = client.batchEvaluate(actions, null);
        List<?> results = (List<?>) r.get("results");
        List<String> got = results.stream().map(x -> variant(((Map<?, ?>) x).get("verdict")))
                .collect(Collectors.toList());
        List<String> want = new ArrayList<>();
        for (JsonNode v : cases.get("batch").get("verdicts")) {
            want.add(tag(v.asText()));
        }
        assertEquals(want, got);
    }

    @Test
    void validate_and_diff_configs() throws Exception {
        JsonNode v = cases.get("validate");
        Map<String, Object> vr = client.validateConfig(v.get("config").asText(), false);
        assertEquals(v.get("valid").asBoolean(), vr.get("valid"));
        assertEquals(v.get("policy_count").asInt(), ((Number) vr.get("policy_count")).intValue());
        JsonNode d = cases.get("diff");
        Map<String, Object> dr = client.diffConfigs(d.get("before").asText(), d.get("after").asText());
        List<?> modified = (List<?>) dr.get("modified");
        List<Object> names = modified.stream().map(m -> ((Map<?, ?>) m).get("name")).collect(Collectors.toList());
        List<Object> want = new ArrayList<>();
        for (JsonNode n : d.get("modified")) {
            want.add(n.asText());
        }
        assertEquals(want, names);
    }

    @Test
    void list_policies_and_reload() throws Exception {
        List<Map<String, Object>> ps = client.listPolicies();
        assertEquals(cases.get("policies").get("count").asInt(), ps.size());
        Map<String, String> types = new HashMap<>();
        for (Map<String, Object> p : ps) {
            types.put(String.valueOf(p.get("name")), variant(p.get("policy_type")));
        }
        cases.get("policies").get("types").fields().forEachRemaining(e ->
                assertEquals(e.getValue().asText(), types.get(e.getKey()), e.getKey()));
        Map<String, Object> reload = client.reloadPolicies();
        assertEquals(cases.get("reload").get("count").asInt(), ((Number) reload.get("reloaded")).intValue());
    }

    @Test
    void pending_approvals_include_the_one_just_created() throws Exception {
        JsonNode c = null;
        for (JsonNode x : cases.get("evaluate")) {
            if (x.path("approval_id").asBoolean(false)) {
                c = x;
            }
        }
        assertNotNull(c, "no approval case in live-cases.json");
        EvaluationResult r = client.evaluate(action(c.get("action")), null, false);
        List<Object> ids = client.listPendingApprovals().stream().map(a -> a.get("id"))
                .collect(Collectors.toList());
        assertTrue(ids.contains(r.getApprovalId()), "approval " + r.getApprovalId() + " not in " + ids);
    }
}
