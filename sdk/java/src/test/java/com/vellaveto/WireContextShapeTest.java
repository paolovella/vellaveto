package com.vellaveto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The context the server actually accepts.
 *
 * <p>The server's {@code EvaluationContext} is {@code deny_unknown_fields} and
 * keeps only {@code agent_id} from a client. {@code sessionId}, {@code callChain}
 * and {@code metadata} used to be serialized, so any request that set one was
 * rejected with 422. The matching server-side cases are vellaveto-server's tower
 * tests ({@code evaluate_rejects_every_legacy_sdk_context_shape}).
 */
class WireContextShapeTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> ACCEPTED = new HashSet<>(Arrays.asList("agent_id", "tenant_id"));

    private static Set<String> keys(EvaluationContext ctx) throws Exception {
        JsonNode node = MAPPER.readTree(MAPPER.writeValueAsString(ctx));
        Set<String> out = new HashSet<>();
        for (Iterator<String> it = node.fieldNames(); it.hasNext(); ) {
            out.add(it.next());
        }
        return out;
    }

    @Test
    void test_context_serializes_only_server_accepted_fields() throws Exception {
        EvaluationContext ctx = new EvaluationContext(
                "s1", "a1", "t1", Arrays.asList("read_file"), Collections.singletonMap("k", "v"));
        Set<String> got = keys(ctx);
        assertTrue(ACCEPTED.containsAll(got), "refused keys on the wire: " + got);
        assertEquals(ACCEPTED, got);
    }

    @Test
    void test_empty_metadata_is_not_serialized() throws Exception {
        // Under NON_NULL an empty map is not null, so this used to send
        // "metadata": {} -- and the server refuses the key whatever its value.
        EvaluationContext ctx = new EvaluationContext(
                null, "a1", null, null, Collections.emptyMap());
        assertEquals(Collections.singleton("agent_id"), keys(ctx));
    }

    private static List<String> captureWarnings(Runnable r) {
        Logger log = Logger.getLogger(VellavetoClient.class.getName());
        List<String> msgs = new ArrayList<>();
        Handler h = new Handler() {
            @Override public void publish(LogRecord rec) { msgs.add(rec.getMessage()); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        log.addHandler(h);
        VellavetoClient.WARNED_UNSENT_CONTEXT_FIELDS.set(false); // once per process
        try {
            r.run();
        } finally {
            log.removeHandler(h);
        }
        return msgs;
    }

    @Test
    void test_warns_when_a_deprecated_field_is_set() {
        List<String> msgs = captureWarnings(() -> VellavetoClient.warnUnsentContextFields(
                new EvaluationContext("s1", "a1", null, null, null)));
        assertTrue(msgs.stream().anyMatch(m -> m.contains("sessionId") && m.contains("not sent")), msgs.toString());
    }

    @Test
    void test_does_not_warn_when_only_accepted_fields_are_set() {
        List<String> msgs = captureWarnings(() -> VellavetoClient.warnUnsentContextFields(
                new EvaluationContext(null, "a1", "t1", null, null)));
        assertTrue(msgs.stream().noneMatch(m -> m.contains("not sent")), msgs.toString());
    }
}
