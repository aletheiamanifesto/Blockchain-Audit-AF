# `effective_risk` — quanto una condizione è davvero percorribile

Un segnale statico ("qui c'è un `mint` senza access control") dice che *esiste* una
debolezza, non che sia *sfruttabile ora*. `effective_risk` è il blocco del finding
che stima la **percorribilità reale** come (a) **gate di eleggibilità** e (b)
**componente spiegabile** dello score. Ogni numero porta con sé la sua evidenza e la
sua confidence; il valore sconosciuto è `null`, **mai `0`**.

## I campi

| gruppo | campi | da dove |
|---|---|---|
| `reachability` | `entry`, `requires_role`, `callable_by_eoa`, `scope` | path puro (dispatcher + regole) |
| `value_path` | `moves_value`, `value_kind`, `max_outflow_estimate`, `outflow_basis` | capability (selettori) + TVL |
| `atomicity` | `single_tx`, `blocks_required`, `capital_required_usd`, `capital_source`, `state_persists_across_blocks` | **fork** (deep stage) |
| `guards` | lista `{kind, active, evidence}` | presenza: statica · `active`: fork |
| `competition` | `public_visibility`, `expected_window_blocks`, `ordering_sensitive` | euristica deterministica |
| `preconditions` | lista `{description, satisfied, evidence}` | mista |
| gate | `eligible`, `blocking_reasons` | formula |
| esito | `value`, `bucket` (none..critical), `components[]`, `config_version` | formula |

Ogni campo osservabile è un `Observation {value, confidence(none/low/medium/high),
evidence:[{source, ref, block}]}`.

## Dove si popola (zero I/O nel path caldo)

- **Statico (fast-path, `scout/fastpath/effective_risk.py::populate_static`)**:
  `reachability`, `value_path` (da capability+TVL), `competition`, `guards` come
  *presenza*. `atomicity` e `guards.active` restano `null`.
- **Fork (deep stage, `confirm_from_fork`)**: quando il verifier conferma un PoC
  (profitto reale su fork), scrive `moves_value`/`destination_controllable`
  (confidence alta) e `single_tx` (media) con evidenza `fork_sim`, poi ri-valuta.
  Senza conferma non si inventa nulla: i dinamici restano `null`.

## Il gate (severo)

```
eligible = callable_by_eoa and moves_value and destination_controllable and single_tx
           and non esiste guardia ATTIVA tra le BLOCKING
```

`blocking_reasons` distingue **dato mancante** (`null`) da **condizione non
soddisfatta** (`False`) da **guardia attiva**: sono cose diverse e si leggono diverse.
Conseguenza: sul solo fast-path `eligible` è quasi sempre `False` (mancano i campi di
fork) — è il comportamento conservativo voluto. Diventa `True` quando il deep stage
conferma l'exploit.

## La formula (moltiplicativa, trasparente)

```
value = clamp(class_prior · reach_w · value_w · atomicity_w
              · guard_penalty · competition_penalty · size_factor, 0, 100)
```

`components[]` riporta sempre il contributo di ciascun fattore. `size_factor` è `1.0`
a TVL ≈ 0 (al deploy il valore non c'è ancora: **non si azzera** il rischio intrinseco;
il TVL semmai amplifica). Tutti i pesi, `class_prior`, `BLOCKING`, `REF_TVL` e le
soglie dei bucket stanno in [`scout/contract/effective_risk_config.py`](../scout/contract/effective_risk_config.py),
versionato (`config_version` finisce nel finding).

## TVL nel tempo

Al deploy il TVL è ≈ 0. `effective_risk` va ricalcolato al **rescore** (T+5m, T+1h,
T+24h) con lo stesso `finding_id` e `revision++`: senza il rescore si perdono proprio
i casi in cui il valore arriva dopo il deployment.

## Compatibilità

Campo **additivo e nullable** (`Finding.effective_risk`): i payload `scout.finding.v1`
restano leggibili, `finding_id` non cambia. Schema a `scout.finding.v1.1`, JSON Schema
in [`schema/finding.schema.json`](../schema/finding.schema.json) (un test ne verifica la
sincronia). I finding già emessi si migrano con `calibration.backfill_effective_risk`
(campi a `null`, non a zero).

## Calibrazione

`scout/calibration.py` ricalcola la confidence **per regola** da TP/(TP+FP) sui
feedback (sottocomando `scout feedback`). L'harness `scout/calibration_replay.py`
misura **recall@75** e **FP/1000** su un corpus etichettato.
