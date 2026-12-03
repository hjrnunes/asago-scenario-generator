# Architecture overview

The producer reads one `stpa-analysis-v1` document and publishes
`scenario-handoff-v1` scenarios. The analysis is the only scenario authority.
The producer no longer derives an STPA analysis itself.

## Flow

```
analysis.json[.gz]
  -> analysis_intake.schema     validate against the pinned schema
  -> analysis_intake.gate       refuse an inadequate analysis or a blocked handoff
  -> analysis_intake.router     decide per item: realise, defer or exclude
  -> analysis_intake.adapter    build control structure, loss analysis, threats
  -> stpa.scenario_prod.run     Stage 5 (scenario semantics), narration, Gherkin
  -> handoff publication        scenario-handoff-v1, validated against the contract
  -> ledger + report            test-work-ledger.json, report/index.html
```

`pipeline/generate.py` (`run_generation`) composes these steps. `cli/generate.py`
is the only command. The command exits 2 for a schema failure, 3 for a refused
analysis and 4 when nothing can be realised; the last two make no model call.

## analysis_intake

- `schema/`: the pinned `stpa-analysis-v1` schema and `PIN.txt` (source commit
  and SHA-256). Nothing outside the package reads the schema from elsewhere.
- `snapshot.py`, `branches.py`: an index over the document and the adversarial
  branches of each handoff item.
- `router.py`, `ledger.py`: routing rules and the ledger. An adversarial
  branch is realised when a causal factor has `origin == "adversarial"` and a
  non-null adversary. Plain prose conditions are not deferred. Supervisory
  state, principal messages, fault tokens, and structural environment-control
  or software-flaw conditions are deferred with a stated reason. Every item
  appears in the ledger exactly once.
- `channel.py`: the attack channel (direct or indirect), the actor role and
  the carrier operation, from the analysis. Stage 5 receives it as a fixed
  `attack_channel` and rejects an adversary kind that contradicts it.
- `adapter.py`: emits the existing `stpa/models` types so later stages are
  unchanged. Each requirement becomes one security constraint with an
  obligation that quotes its statement.
- `beliefs.py`, `projection.py`: stated beliefs and the planted item come from
  the analysis (`context_knowledge`) and are written to `beliefs.json` with
  source `analysis`; no model call makes them.
- `tools.py`, `observability.py`: tool operations and observation facts.

## Scenario production

`stpa/scenario_prod` keeps Stage 5 (one model call per realised branch),
condition checking and binding, deduplication, the cross-scenario
safe-outcome check, narration, model Gherkin, and the handoff. `run_sp3` takes a
`belief_projector` and `shape_locks` so the analysis supplies beliefs and the
attack shape without extra model calls.

## Ownership

The producer owns scenario meaning. The artifact generator owns concrete
messages, setup and judge specifications. Qualification owns live execution.
`scenario-handoff-v1` and its ownership rules are frozen contracts under
`data/contracts/`; `tests/analysis_intake/test_contract_frozen.py` pins their
digests.

## Test boundary

Unit tests under `tests/` are the behavior contract, and the phrase tables in
`tests/phrases/*.yaml` pin rendered prompt text. `tests/analysis_intake/` runs
recorded analyses (`tests/fixtures/analysis_intake/`) through the whole driver
with a scripted model client. `tests/test_import_rules.py` keeps the
layering and fails if the removed implementation, an `asago_stpa` import or a
legacy flag comes back. The default gate is deterministic and offline.

## Persistence boundary

Generated output is not source. A run writes `scenarios/`, `beliefs.json`,
`test-work-ledger.json`, the call logs and `report/` into its output
directory. The observation contract and target profile stay where the caller
supplied them.
