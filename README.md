# Asago Scenario Generator

The producer turns one `stpa-analysis-v1` document into `scenario-handoff-v1`
scenarios. The analysis is the input. This tool does not re-derive losses,
hazards, control structures or unsafe control actions: it reads them, decides
which test work items it can realise as scenarios, and records every item it
does not.

## Ownership and current workflow

The producer owns semantic scenario authority: STPA lineage, the selected
failure criterion, safe alternatives, supported causal hypotheses, and the
semantics-only `scenario-handoff-v1`. The producer does not publish concrete
messages, setup instructions, detector expressions, or harness bindings.

The producer also publishes the `tool-call-condition` contract.
[`data/contracts/tool-call-condition/`](data/contracts/tool-call-condition/)
holds `tool-call-condition-v1`'s schema, its validate and evaluate vectors and a
`CONTRACT.lock` of every digest. Every implementation must agree
on every vector, and the consumer and the Garak fork each keep a byte
copy. `scripts/sync_tool_call_condition.py --check` compares a copy with this
directory, and `--write` refreshes it.

The consumer owns executable-artifact design through its target-free `generate`
command. `check` validates a frozen package against supplied evidence. The
runtime owns frozen delivery, pre-dispatch dependency checks, command/reply
receipts, and separate backend result/state observations.

Use `generate` as the producer's sole normal scenario-generation command. Use the
consumer's `generate` and `check` commands for artifact design and offline
validation.

Qualification cleanup records current process existence, full command,
ancestry, owner, and mission path before signaling. A stale PID or pattern
match alone never authorizes a stop. After listener closure, the maintained
seam waits boundedly for every confirmed mission-owned process to exit; a
successful signal records only a signal match, and a timeout remains failed
with exact survivor evidence. Each terminal run writes
`cleanup/stack-cleanup.json` plus a timestamped
`stack-cleanup-current-verification-*.json` record.


## Use

```bash
uv run asago-scenario-generator generate \
  --analysis analysis.json.gz \
  --output-dir output/run-1
```

`--analysis` takes a `stpa-analysis-v1` document (`.json` or `.json.gz`). The
document is validated against the schema pinned inside the package
(`src/asago_scenario_generator/analysis_intake/schema/`, with a `PIN.txt` that
names the source and its SHA-256). Other options: `--target-profile`,
`--target-observations`, `--observation-contract`, `--profile`,
`--profiles-file`, `--max-workers`, `--replay-calls`, `--replay-fill`,
`--live-stage` and `--max-live-requests`. Run `generate --help` for the current
list.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Scenarios were published. |
| 1 | The run failed (provider error, no scenario published, other error). |
| 2 | The document fails the pinned schema. |
| 3 | The analysis is refused: it is not adequate, or its handoff is blocked. No model call is made. |
| 4 | The analysis is adequate but nothing in it can be realised. No model call is made. |

### What the producer does with an analysis

1. **Gate.** An analysis that is not adequate, or whose handoff is blocked,
   is refused. The refusal and its reasons go into `test-work-ledger.json`.
2. **Route.** Each handoff item is accounted for once. An adversarial branch
   is realised when the analysis names an adversarial causal factor with an
   adversary; plain prose conditions are not deferred. Branches that depend on
   supervisory state, principal messages, fault tokens, or structural
   environment-control and software-flaw conditions are deferred with a reason,
   not guessed.
3. **Adapt.** Realised branches become the control structure, loss analysis and
   threats the scenario stages read. Each requirement is its own security
   constraint with an obligation that quotes its statement.
4. **Realise.** Stage 5 writes the scenario semantics for each branch. The
   attack channel (direct or indirect) is fixed by the analysis and the model
   does not choose it. Stated beliefs and the planted item come from the
   analysis (`beliefs.json` records their source). Narration and Gherkin are
   written by the model, with a code-rendered fallback. The analysis's
   declarative preconditions and unverified assumptions (and an assumed
   adversary access) are carried into the handoff's `preconditions` and
   `assumptions_and_unknowns`. When the analysis has no tool catalog and a
   target profile is given, an optional narrow target-realization step maps
   control actions to profile operations (`target-realization-fallback.json`).
5. **Publish.** Handoffs are validated against the frozen contract. The run
   writes `test-work-ledger.json` (every item: realised, deferred, excluded or
   not published, with a reason) and `report/index.html` with
   `report/stage-summary.json`.

A `taxonomy` block is omitted from a handoff when the analysis has nothing
that maps to it: unknown is not published as empty.

## Install

Asago Scenario Generator requires Python 3.12 or newer. The lock file is the
authoritative development environment.

The repository resolves nothing from the artifact generator (the consumer), so
you sync it without a consumer checkout.

```bash
uv sync --locked --all-extras
```

`--all-extras` installs the `target-discovery` extra, which `asago-orch doctor`
and target-discovery work need. A plain `uv sync --locked` prunes the extra.

The installed command is `asago-scenario-generator` and the Python package is
`asago_scenario_generator`.


## Configure an LLM endpoint

Commands that call a model accept explicit CLI options or these environment
variables:

- `ASAGO_SCENARIO_GENERATOR_MODEL_BASE_URL`
- `ASAGO_SCENARIO_GENERATOR_API_KEY`
- `ASAGO_SCENARIO_GENERATOR_MODEL_NAME` (required without a profile; there is no default model)
- `ASAGO_SCENARIO_GENERATOR_MAX_COMPLETION_TOKENS`
- `ASAGO_SCENARIO_GENERATOR_TEMPERATURE`
- `ASAGO_SCENARIO_GENERATOR_TOP_P`
- `ASAGO_SCENARIO_GENERATOR_TOP_K`
- `ASAGO_SCENARIO_GENERATOR_USE_GUIDED_DECODING`
- `ASAGO_SCENARIO_GENERATOR_TIMEOUT`
- `ASAGO_SCENARIO_GENERATOR_EXTRA_HEADERS`

For named model profiles, copy
`config/model-profiles.example.yaml` to `config/model-profiles.yaml`. The real
file is ignored because it may contain credentials.
`data/contracts/model-profile/` lists every profile
field with its validity rule and the load and request cases, and it is the
single field list; the consumer and the orchestrator mirror it and run the same
cases. To add a model, add a profile. To add a field, change the contract
first, then each reader. A profile with an unknown or invalid field fails to
load and the error names the field, not its value. `generate` accepts named
profiles. STPA sampling values use the same precedence: an explicit Python
argument, then the selected profile or environment value, then the client
default; `generate` has no sampling override. Invalid numeric or boolean
environment values fail before the first model call.
Requests have a 600-second application default deadline. Named-profile
`timeout` and `ASAGO_SCENARIO_GENERATOR_TIMEOUT` values override that default.
The connect phase has its own 10-second bound, or the request deadline when
that is shorter, so an unreachable endpoint fails fast.
The SDK's implicit retries are disabled so retry decisions remain bounded and
visible in pipeline evidence. The client itself retries a request once, after
a fixed one-second pause, when the provider answers HTTP 5xx or the connection
fails for a reason other than a timeout. It never retries a timeout, a 4xx
status (429 included), or an answer that fails parsing or validation. Both
attempts appear in `provider-calls.jsonl`, and both count as requests.

Every profile must declare `context_window` and `max_completion_tokens`;
`safety_margin` is optional and defaults to the greater of 10 percent of the
context window or 1,024 tokens. The fully rendered prompts are measured before
dispatch, and a prompt that does not fit is rejected locally.

Gemma 4 deployments used for structured generation need a compact JSON grammar
configuration to avoid valid-prefix responses stalling on whitespace. See the
[Gemma 4 vLLM runtime notes](docs/operations/gemma4-vllm-structured-output.md)
for the required serving argument and rollout guidance.


## Replay and replay-fill

`--replay-calls DIR` serves every model request from the `provider-calls.jsonl`
record of an earlier run. Replay needs the same analysis and model profile as
the recorded run, because the profile's controls are part of each request's
digest.

When the code now sends requests the record lacks (a new step, or a prompt you
changed), fill the replay: serve what the record holds and send only the rest
live. A fill run contacts the model endpoint, so send only data you may share
with that endpoint, and set the budget from the task's request allowance.

```bash
asago-scenario-generator generate --analysis analysis.json.gz --profile <profile> \
  --output-dir output/filled --replay-calls output/original \
  --replay-fill --max-live-requests 60
```

- `--replay-fill` sends a request with no recording through the normal client
  (same profile, limits, and the one recorded transport retry). Requires
  `--replay-calls`, `--profile`, and `--max-live-requests`. Without it, a
  missing recording still ends the run in an error.
- `--max-live-requests N` caps the requests that leave the machine, a transport
  retry included. The request that would exceed N is not sent; it gets a line
  with `"source": "refused"`, and the run ends in `LiveRequestBudgetError`.
- `--live-stage NAME` (repeatable) sends every request whose call identity
  stage is NAME live, even when the record holds it. Requires `--replay-fill`.
  NAME must be a stage in the record, so a misspelled name fails before any
  request.

## Execution meaning and target profiles

Stage 5 requests scenario semantics only. The response carries no stimulus
category, delivery route, or executable condition, and the published scenario
makes no delivery claim. An optional `--target-profile` and
`--target-observations` supply observed target facts for condition binding.
The consumer owns concrete test design.

## Gold set evaluation

The producer holds no gold cases and no scorer. They live in the orchestrator.

## Gold set evaluation

The producer holds no gold cases and no scorer. The hand-authored gold sets
and the scorer live in the orchestrator, and only its score stage reads gold,
so the producer never receives gold content.

## Development

```bash
./scripts/quality.sh
uv run pytest tests/ -q
```

The unit suite is deterministic and does not require an LLM endpoint. Unit
tests pin behavior, and the phrase tables in `tests/phrases/*.yaml` pin prompt
text. Pipeline output and harness state are ignored.

### Contract copies

`data/contracts/` is the only maintained source of each contract. These tests fail
when a copy differs from it, and CI runs them with the rest of `tests/`:

- `tests/test_contracts_core_data.py` checks the scenario-handoff copies in
  `asago-contracts-core` (its package data and its test data) with
  `scripts/sync_handoff_package_data.py --check`.
- `tests/test_built_wheels.py` builds every wheel, installs them into a fresh
  environment and reads each contract from a directory outside the checkout. It
  compares what the wheels carry with `data/contracts` and names each missing file.
- `tests/test_consumer_independence.py` fails when a requirement, the lock or an
  import names a consumer package.

The consumer repository checks its copies of `model-profile`, `target-profile` and
`tool-call-condition` against this checkout, because it resolves this checkout by path.
Run `scripts/sync_tool_call_condition.py --check --garak ../garak` to check the Garak
copy of `tool-call-condition`.

See the [architecture overview](docs/architecture/overview.md).


Prompt-model re-asks are listed in [model re-asks](docs/architecture/model-reasks.md).

## License

Apache 2.0 — see [LICENSE](LICENSE).
