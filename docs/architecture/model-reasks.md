# Model re-asks

This page lists every request the producer sends after a reply was refused,
or after the request itself failed. Nothing else re-sends a request. When
you add, remove, or change a re-ask, update this page and the summary in
`CLAUDE.md`.

The page counts at two levels:

- An **attempt** is one `call_with_policy` request and one `calls.jsonl`
  entry. Every application-level re-ask below is a new attempt. An attempt
  that the prompt preflight blocks (over budget) still gets its
  `calls.jsonl` entry, but it sends nothing: it has no
  `provider-calls.jsonl` record and is not counted in `CallOutcome.calls`.
- A **provider request** is one record in `provider-calls.jsonl`, which
  `generate` always records. One attempt holds one provider request, plus
  any the client re-sends inside it. The client's re-asks get no
  `calls.jsonl` entry of their own. They share the attempt's entry, which
  names each of its records under `provider_requests`.

A replay-fill run counts provider requests sent live against
`--max-live-requests`. Requests it serves from the record do not count.

Step call counts come from `CallOutcome.calls`. That figure counts the
attempts that were sent, plus the client's transport retries and
service-tier fallback requests. 
Paths are relative to `src/asago_scenario_generator/stpa/`. "Max" means the
most extra attempts per unit, on top of the first one. Each bound below
leaves out the client's re-asks. Inside every attempt, the client can still
add a transport retry and a service-tier fallback, and the fallback can take
its own transport retry. With a fallback configured, one attempt can
therefore reach 4 provider requests; without one, 2.

## Client

| Re-ask | Where | Trigger | Sends | Max | If it fails too |
| --- | --- | --- | --- | --- | --- |
| Transport retry | `infra/transport_retry.py` `retry_once`; `infra/provider_record.py` `exchange_with_retry` | HTTP 5xx, or a connection error that is not a timeout. Timeouts, every 4xx (429 included) and invalid answers are not retried here. | The same request, after a 1 s pause. Its record names `retry_of`. A replay re-sends it only when the record holds the retry. | 1 per send | The error reaches the attempt. |
| Service-tier fallback | `infra/llm.py` `_complete` | HTTP 429 when the profile sets `service_tier` and `service_tier_fallback` | The same request on the fallback tier, which can take its own transport retry. The attempt's request controls set `service_tier_fallback_used`. | 1 per attempt | The error reaches the attempt. The fallback has its own `provider-calls.jsonl` record and is counted in `CallOutcome.calls`, as is its transport retry. |

An error that reaches the attempt this way is a provider or transport
failure: a timeout, a 4xx (a 429 included, after any fallback), a 5xx after
the transport retry, or a connection error, from the SDK or as a built-in
`TimeoutError` or `ConnectionError`. `is_provider_failure`
(`infra/provider_record.py`, also exported by `infra/llm_helpers.py`)
recognizes it, and the routing and governance adapters raise it as
`ProviderCallError`. Each error record in `provider-calls.jsonl` keeps this
category as `provider_failure`, and a replay raises the rebuilt error with
it, so a replay re-asks exactly where the live run did. A malformed
response body that the SDK could not decode is not a provider failure; it
replays as a `JSONDecodeError`. An error recorded before the key existed is
classified by its recorded type. No caller-level re-ask below
follows such a failure: the client has already made the one retry it earns,
so the step goes straight to its "If it fails too" outcome. Only a reply
that fails decoding or validation earns a re-ask.

## The shared correction policy

`call_with_policy` (`infra/llm_helpers.py`) applies a `CorrectionPolicy` to
each call. Both counts default to 0, so `CorrectionPolicy()` re-asks nothing.

- `json_retries`: a reply that does not decode is sent again with the same
  prompt.
- `validation_retries`: a correction request for a schema, parser, or
  validator failure. It sends the original prompt, then the policy's
  `feedback`, then the exact error. It can also include the prior reply
  (`include_response`) and the schema (`include_schema`).
- `correct_undecodable`: a reply that does not decode, and that no
  `json_retries` repeat covers, also earns that correction.

A JSON repeat that is still undecodable can therefore go on to earn the
correction. Most steps below also make a second call themselves (a
caller-level re-ask), using `CorrectionPolicy()` for it.

## Stage 5 and scenario production

| Re-ask | Where | Trigger | Sends | Max | If it fails too |
| --- | --- | --- | --- | --- | --- |
| BDI correction | `scenario_prod/stage5/generate.py` `_call_bdi_with_bounded_length_retry` | A schema, parser or validator failure. A reply that does not decode gets no correction. | The original prompt, then the repair codes, the prior reply and the error. The prior reply is shown with each operation name outside the request's inventory replaced by null (`stage5/prior_reply.py`): the discriminating condition's, the failure call's and the observation criteria's. A reply with none is shown as it came. The error still names the refused value. | 1 | It goes to the concise retry or the condition correction below, or the scenario fails. |
| Concise retry | `generate.py` `_call_bdi_with_bounded_length_retry` | The original reply or its correction stopped at the completion cap | The original prompt, plus an instruction to return only a concise reply. It requests a 2,048-token cap. When the profile sets `reasoning_effort`, the client raises that cap to the profile's `max_completion_tokens` if that is larger (`model_profiles.py` `reasoning_completion_cap`). The retry can earn its own correction. | 1, plus its correction | The scenario fails. If the first stop at the cap returned no content, the remaining Stage 5 candidates are also skipped. |
| Condition correction | `generate.py` and `stage5/condition_retry.py` `earns_second_correction` | After the first correction, the discriminating condition still fails, and the draft without it would be `analytical_only` or `failure_call`. It never follows a concise retry. | The original prompt, then the feedback, the second reply and the error. The second reply is shown as the BDI correction shows the first, with each operation name outside the inventory replaced by null. | 1 | A condition-less draft is published if code can recover one. Otherwise the scenario fails. |
| Gherkin | `scenario_prod/model_gherkin.py` | A schema or check failure | The original prompt, then the feedback, the error and the prior reply | 1 | The fallback Gherkin is used. |
| Narration | `scenario_prod/narration.py` | A schema or check failure | The original prompt, then the feedback, the error and the prior reply | 1 | The narration that does not come from the model is kept. |

The BDI call for one scenario makes at most 4 attempts, not counting the
client's re-asks. The worst case is a reply, a correction that stops at the
cap, the concise retry, and the retry's correction.

## Target realization (optional fallback)

| Re-ask | Where | Trigger | Sends | Max | If it fails too |
| --- | --- | --- | --- | --- | --- |
| Inventory correction | `stpa/target_realization/provider.py` `_map_action` | The mapping reply names an operation outside the target profile's inventory | The original prompt, then the unoffered name and the offered inventory | 1 | The action stays unmapped. |

The verifier makes no re-ask. The fallback runs only when the analysis has no
tool catalog and an execution target profile is supplied.

## Calls that make no re-ask

- Target discovery: the interpreter and its verifier.
