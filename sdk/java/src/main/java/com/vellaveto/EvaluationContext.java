package com.vellaveto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Identity context for policy evaluation.
 *
 * <p>The server's evaluate and simulate endpoints are stateless. Their
 * {@code EvaluationContext} is {@code deny_unknown_fields} and keeps only
 * {@code agent_id} from a client; {@code tenant_id} is sent, but the server takes
 * the tenant from its own middleware.
 *
 * <p>{@code sessionId}, {@code callChain} and {@code metadata} used to be
 * serialized, so any request that set one was rejected with 422. They remain on
 * the type for compatibility, are not serialized, and setting one logs a warning.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class EvaluationContext {

    static final int MAX_SESSION_ID_LENGTH = 256;
    static final int MAX_AGENT_ID_LENGTH = 256;
    static final int MAX_TENANT_ID_LENGTH = 64;
    static final int MAX_CALL_CHAIN_LENGTH = 100;
    static final int MAX_CALL_CHAIN_ENTRY_LENGTH = 256;
    static final int MAX_METADATA_ENTRIES = 100;

    /** Not serialized: the server refuses a {@code session_id} field. */
    @JsonIgnore
    private final String sessionId;

    @JsonProperty("agent_id")
    private final String agentId;

    @JsonProperty("tenant_id")
    private final String tenantId;

    /** Not serialized: the server's call_chain holds structured entries and is discarded anyway. */
    @JsonIgnore
    private final List<String> callChain;

    /** Not serialized: the server refuses a {@code metadata} field. */
    @JsonIgnore
    private final Map<String, Object> metadata;

    public EvaluationContext(String sessionId, String agentId, String tenantId,
                            List<String> callChain, Map<String, Object> metadata) {
        this.sessionId = sessionId;
        this.agentId = agentId;
        this.tenantId = tenantId;
        this.callChain = callChain;
        this.metadata = metadata;
    }

    /** @deprecated Not sent: the server is stateless and refuses it. */
    @Deprecated
    @JsonIgnore
    public String getSessionId() { return sessionId; }
    public String getAgentId() { return agentId; }
    public String getTenantId() { return tenantId; }
    /** @deprecated Not sent: the server discards a client call chain. */
    @Deprecated
    @JsonIgnore
    public List<String> getCallChain() { return callChain; }
    /** @deprecated Not sent: the server refuses it. */
    @Deprecated
    @JsonIgnore
    public Map<String, Object> getMetadata() { return metadata; }

    /**
     * Names of deprecated fields the caller set. None of them is serialized;
     * the client logs one warning when this is non-empty.
     */
    List<String> unsentFields() {
        List<String> set = new ArrayList<>();
        if (sessionId != null && !sessionId.isEmpty()) set.add("sessionId");
        if (callChain != null && !callChain.isEmpty()) set.add("callChain");
        if (metadata != null && !metadata.isEmpty()) set.add("metadata");
        return set;
    }

    /**
     * Validates context fields for safe bounds.
     * SECURITY: Prevents oversized or malicious context fields.
     *
     * @throws VellavetoException if validation fails
     */
    public void validate() throws VellavetoException {
        if (sessionId != null) {
            if (sessionId.length() > MAX_SESSION_ID_LENGTH) {
                throw new VellavetoException("session_id exceeds max length " + MAX_SESSION_ID_LENGTH);
            }
            ValidationUtils.rejectControlAndFormatChars(sessionId, "session_id");
        }
        if (agentId != null) {
            if (agentId.length() > MAX_AGENT_ID_LENGTH) {
                throw new VellavetoException("agent_id exceeds max length " + MAX_AGENT_ID_LENGTH);
            }
            ValidationUtils.rejectControlAndFormatChars(agentId, "agent_id");
        }
        if (tenantId != null) {
            if (tenantId.length() > MAX_TENANT_ID_LENGTH) {
                throw new VellavetoException("tenant_id exceeds max length " + MAX_TENANT_ID_LENGTH);
            }
            ValidationUtils.rejectControlAndFormatChars(tenantId, "tenant_id");
        }
        if (callChain != null) {
            if (callChain.size() > MAX_CALL_CHAIN_LENGTH) {
                throw new VellavetoException("call_chain has " + callChain.size()
                        + " entries, max " + MAX_CALL_CHAIN_LENGTH);
            }
            for (int i = 0; i < callChain.size(); i++) {
                String entry = callChain.get(i);
                if (entry == null) continue;
                if (entry.length() > MAX_CALL_CHAIN_ENTRY_LENGTH) {
                    throw new VellavetoException("call_chain[" + i + "] exceeds max length "
                            + MAX_CALL_CHAIN_ENTRY_LENGTH);
                }
                ValidationUtils.rejectControlAndFormatChars(entry, "call_chain[" + i + "]");
            }
        }
        if (metadata != null && metadata.size() > MAX_METADATA_ENTRIES) {
            throw new VellavetoException("metadata has " + metadata.size()
                    + " entries, max " + MAX_METADATA_ENTRIES);
        }
    }
}
