package com.vellaveto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The verdict shapes a real server actually sends.
 *
 * <p>The server's {@code Verdict} is an externally tagged serde enum, so
 * serde_json emits a bare string for the unit variant and an object keyed by the
 * variant name for the others:
 *
 * <pre>
 *   "Allow"
 *   {"Deny": {"reason": "Path blocked by policy"}}
 *   {"RequireApproval": {"reason": "needs operator"}}
 * </pre>
 *
 * <p>This client handled both shapes already, but nothing tested it: no fixture
 * in this SDK ever fed the object form, and the only place it appeared was a
 * comment on the parser. The Python SDK was missing the object branch entirely
 * and raised AttributeError on every deny, while its own fixtures asserted a flat
 * shape the server never sends, so its suite stayed green throughout. These cases
 * exist so this SDK cannot regress into that state unnoticed.
 *
 * <p>The literals below match vellaveto-types' golden test,
 * {@code test_verdict_wire_shape_is_externally_tagged}, which pins the Rust side.
 *
 * <p>{@code parseEvaluationResult} is private and stays private: this reaches it
 * by reflection rather than widening the shipped API surface for a test.
 */
class WireVerdictShapeTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static EvaluationResult parse(String json) throws Exception {
        VellavetoClient client = VellavetoClient.builder("http://localhost:8080").build();
        Method m = VellavetoClient.class.getDeclaredMethod("parseEvaluationResult", JsonNode.class);
        m.setAccessible(true);
        return (EvaluationResult) m.invoke(client, MAPPER.readTree(json));
    }

    @Test
    void test_allow_bare_string_parses() throws Exception {
        assertEquals(Verdict.ALLOW, parse("{\"verdict\":\"Allow\"}").getVerdict());
    }

    @Test
    void test_deny_object_form_parses_and_keeps_reason() throws Exception {
        EvaluationResult r =
                parse("{\"verdict\":{\"Deny\":{\"reason\":\"Path blocked by policy\"}}}");
        assertEquals(Verdict.DENY, r.getVerdict());
        // The nested reason is the only place the server puts it.
        assertEquals("Path blocked by policy", r.getReason());
    }

    @Test
    void test_require_approval_object_form_parses_and_keeps_reason() throws Exception {
        EvaluationResult r =
                parse("{\"verdict\":{\"RequireApproval\":{\"reason\":\"needs operator\"}},"
                        + "\"approval_id\":\"a-1\"}");
        assertEquals(Verdict.REQUIRE_APPROVAL, r.getVerdict());
        assertEquals("needs operator", r.getReason());
        assertEquals("a-1", r.getApprovalId());
    }

    /**
     * A verdict object with more than one key must never resolve to Allow.
     *
     * <p>An externally tagged enum carries exactly one key, so a server cannot
     * legitimately send two. This used to take the first Jackson field, which
     * follows document order, so a hostile or compromised server could put
     * {@code Allow} first and smuggle it past the enforcement point. Key order is
     * varied here so an order-dependent implementation cannot pass.
     */
    @Test
    void test_ambiguous_multi_tag_verdict_fails_closed() throws Exception {
        String[] ambiguous = {
            "{\"verdict\":{\"Allow\":{},\"Deny\":{\"reason\":\"x\"}}}",
            "{\"verdict\":{\"Deny\":{\"reason\":\"x\"},\"Allow\":{}}}",
            "{\"verdict\":{\"Allow\":{},\"RequireApproval\":{\"reason\":\"x\"}}}",
            "{\"verdict\":{\"Allow\":{},\"Junk\":{}}}",
        };
        for (String json : ambiguous) {
            assertEquals(Verdict.DENY, parse(json).getVerdict(), "must fail closed: " + json);
        }
    }

    @Test
    void test_unrecognised_verdicts_fail_closed() throws Exception {
        String[] bad = {
            "{\"verdict\":null}",
            "{\"verdict\":123}",
            "{\"verdict\":[]}",
            "{\"verdict\":[\"Deny\"]}",
            "{\"verdict\":\"denied_by_policy\"}",
            "{\"verdict\":{}}",
            "{\"verdict\":{\"Unknown\":{\"reason\":\"x\"}}}",
            "{}",
        };
        for (String json : bad) {
            assertEquals(Verdict.DENY, parse(json).getVerdict(), "must fail closed: " + json);
        }
    }

    @Test
    void test_flat_lowercase_shape_still_parses() throws Exception {
        EvaluationResult r = parse("{\"verdict\":\"deny\",\"reason\":\"flat\"}");
        assertEquals(Verdict.DENY, r.getVerdict());
        assertEquals("flat", r.getReason());
    }
}
