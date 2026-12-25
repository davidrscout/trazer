-- init_engagement.sql — ESQUEMA INIT COMPLETO (deuda PMv2 L718) — V2.7 runtime
-- Fuente canónica: PROMPT_MAESTRO_v2 L367-633 (PRAGMAs + 21 tablas DDL, reproducidas
-- fielmente; extensiones solo aditivas al final: índices y vista de apoyo).
-- Uso: sqlite3 engagement.db < init_engagement.sql  · o vía init_engagement.py
-- Contrato: WAL SIEMPRE · FK ON · single-writer · secretos por referencia (DPAPI/no-claro)
-- ── REVISIÓN W2B (2026-12-07, Decreto-D2 · «CIELO-LIBRE»×2) — ADD-ONLY ──────────
-- Extensión R42 (matriz-de-autorización puertas×llaves×fase): +2 tablas al-final
--   doors · authorization_matrix  (21 → 23, add-only). Base 21-tablas INTACTA
--   (G12-shipped); nada re-numerado; invariante R42 cableado al CHECK. rev-doc-first.
-- ── REVISIÓN W3 (2026-12-07, ONDA-W3 paso-2 · «MENSURA-BIS») — ADD-ONLY ─────────
-- Extensión PASSAT1 (banco pass@1, protocolo D5 §3.2): +5 tablas al-final
--   passat1_pool · passat1_batches · passat1_cards · passat1_attempts · passat1_metrics
--   (+ vista v_passat1_board, add-only). Base 21 + W2B-2 quedan byte-intactas;
--   nada re-numerado; invariante R39 (verdict=TRUE ⇒ oráculo ∧ t≥0) cableado por
--   TRIGGER (defensa-en-profundidad sobre la regla-de-glue §3.2). rev-doc-first.

PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;

-- Versionado schema con checksum
CREATE TABLE schema_meta (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL,
  checksum TEXT NOT NULL
);

-- Engagement raíz
CREATE TABLE engagements (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('HTB','LAB','ENTERPRISE')),
  status TEXT NOT NULL CHECK(status IN ('INIT','ACTIVE','PAUSED','HIBERNATED','CLEANUP','CLOSED','STOPPED')),
  scope_json TEXT NOT NULL,
  roe_json TEXT NOT NULL,
  current_phase TEXT NOT NULL,
  token_budget INTEGER NOT NULL,
  time_budget_ms INTEGER NOT NULL,
  checkpoint_seq INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  closed_at TEXT
);

-- Presupuesto por fase
CREATE TABLE phases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  name TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','ACTIVE','PAUSED','DONE','BUDGET_EXHAUSTED')),
  time_budget_ms INTEGER NOT NULL,
  time_used_ms INTEGER NOT NULL DEFAULT 0,
  token_budget INTEGER NOT NULL,
  token_used INTEGER NOT NULL DEFAULT 0,
  started_at TEXT, ended_at TEXT,
  UNIQUE(engagement_id,name)
);

-- Grafo de rutas nodos (R11 formalizado)
CREATE TABLE nodes (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  kind TEXT NOT NULL,
  ref TEXT NOT NULL,
  label TEXT NOT NULL,
  state TEXT NOT NULL,
  confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  archived INTEGER NOT NULL DEFAULT 0,
  UNIQUE(engagement_id,kind,ref)
);

-- Aristas grafo
CREATE TABLE edges (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  src_node_id TEXT NOT NULL REFERENCES nodes(id),
  dst_node_id TEXT NOT NULL REFERENCES nodes(id),
  technique TEXT NOT NULL,
  preconditions_json TEXT NOT NULL DEFAULT '[]',
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  evidence_strength REAL NOT NULL CHECK(evidence_strength BETWEEN 0 AND 5),
  impact REAL NOT NULL CHECK(impact BETWEEN 0 AND 5),
  cost REAL NOT NULL CHECK(cost BETWEEN 0 AND 5),
  risk REAL NOT NULL CHECK(risk BETWEEN 0 AND 5),
  confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1),
  backward_bonus REAL NOT NULL DEFAULT 0 CHECK(backward_bonus BETWEEN 0 AND 0.30),
  score REAL NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('HYPOTHESIS','READY','LOCKED','VERIFIED','FAILED','GRAVEYARD','OUT_OF_SCOPE')),
  last_scored_at TEXT NOT NULL,
  UNIQUE(engagement_id,src_node_id,dst_node_id,technique)
);

-- Cred-cache formalizado. Secretos REFERENCIADOS no almacenados en claro (DPAPI).
CREATE TABLE credentials (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  hash_id TEXT NOT NULL,
  username TEXT, domain TEXT,
  secret_kind TEXT NOT NULL,
  secret_ref TEXT NOT NULL,
  source_evidence_id TEXT,
  status TEXT NOT NULL CHECK(status IN ('UNVERIFIED','VALID','INVALID','EXPIRED','REVOKED')),
  valid_on_json TEXT NOT NULL DEFAULT '[]',
  last_verified_at TEXT,
  UNIQUE(engagement_id,hash_id)
);

CREATE TABLE evidence (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  kind TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL,
  captured_at TEXT NOT NULL, source_command_id TEXT,
  parser_version TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}',
  UNIQUE(engagement_id,sha256,path)
);

CREATE TABLE missions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  parent_mission_id TEXT,
  route_id TEXT NOT NULL REFERENCES edges(id),
  module TEXT NOT NULL,
  agent_id TEXT,
  packet_json TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('QUEUED','DISPATCHED','RUNNING','VERIFYING','INTEGRATED','FAILED','ESCALATED','CANCELLED','EXPIRED')),
  max_calls INTEGER NOT NULL, max_tokens INTEGER NOT NULL, max_minutes INTEGER NOT NULL,
  calls_used INTEGER NOT NULL DEFAULT 0, tokens_used INTEGER NOT NULL DEFAULT 0,
  expected_effect_json TEXT NOT NULL, verification_status TEXT NOT NULL DEFAULT 'PENDING',
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT
);

CREATE TABLE commands_log (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  mission_id TEXT NOT NULL REFERENCES missions(id),
  tool_name TEXT NOT NULL, tool_version TEXT NOT NULL,
  argv_json TEXT NOT NULL, cwd TEXT NOT NULL,
  started_at TEXT NOT NULL, ended_at TEXT, duration_ms INTEGER,
  exit_code INTEGER, stdout_ref TEXT, stderr_ref TEXT,
  raw_sha256 TEXT,
  compression TEXT NOT NULL DEFAULT 'zstd' CHECK(compression IN ('zstd','none')),
  bytes_raw INTEGER NOT NULL DEFAULT 0, bytes_compressed INTEGER NOT NULL DEFAULT 0,
  dedup_signature TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE
);

CREATE TABLE verifications (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  mission_id TEXT NOT NULL REFERENCES missions(id),
  validator_id TEXT NOT NULL,
  observable_type TEXT NOT NULL,
  expected_json TEXT NOT NULL,
  observed_json TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL,
  independent_context_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('VERIFIED','NOT_VERIFIED','INCONCLUSIVE','DISCREPANCY')),
  created_at TEXT NOT NULL
);

-- Registro decisiones Cause→Evidence→Action→ExpectedSignal (R31/N.05)
CREATE TABLE decisions (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  mission_id TEXT,
  cause TEXT NOT NULL, evidence_ids_json TEXT NOT NULL,
  action TEXT NOT NULL, expected_signal TEXT NOT NULL,
  actual_signal TEXT, result TEXT,
  backpointer_id TEXT,
  reasoning_json TEXT NOT NULL, created_at TEXT NOT NULL
);

-- Graveyard formalizado
CREATE TABLE negative_findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  signature TEXT NOT NULL,
  target TEXT NOT NULL, technique TEXT NOT NULL,
  causa_muerte TEXT NOT NULL CHECK(causa_muerte IN ('no_evidence_2x','technique_exhausted','timeout','scope_boundary')),
  attempts INTEGER NOT NULL, evidence_ids_json TEXT NOT NULL,
  cooldown_until TEXT, created_at TEXT NOT NULL,
  UNIQUE(engagement_id,signature)
);

CREATE TABLE route_locks (
  route_id TEXT PRIMARY KEY REFERENCES edges(id),
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  owner_agent_id TEXT NOT NULL, mission_id TEXT NOT NULL REFERENCES missions(id),
  status TEXT NOT NULL CHECK(status IN ('ACTIVE','RELEASED','EXPIRED')),
  acquired_at TEXT NOT NULL, heartbeat_at TEXT NOT NULL, lease_expires_at TEXT NOT NULL
);

CREATE TABLE checkpoints (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  seq INTEGER NOT NULL, db_path TEXT NOT NULL, manifest_path TEXT NOT NULL,
  sha256 TEXT NOT NULL, evidence_root_hash TEXT NOT NULL,
  trigger TEXT NOT NULL,
  restore_tested INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, UNIQUE(engagement_id,seq)
);

CREATE TABLE budget_ledger (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  phase TEXT NOT NULL, module TEXT NOT NULL, mission_id TEXT,
  tokens_in INTEGER NOT NULL, tokens_out INTEGER NOT NULL,
  cost_usd REAL NOT NULL,
  time_ms INTEGER NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE tool_registry (
  name TEXT NOT NULL, version TEXT NOT NULL,
  path TEXT NOT NULL, sha256 TEXT NOT NULL,
  capabilities_json TEXT NOT NULL, platforms_json TEXT NOT NULL,
  benchmark_json TEXT NOT NULL DEFAULT '{}',
  changelog TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('ACTIVE','DISABLED','QUARANTINED')),
  PRIMARY KEY(name,version)
);

-- Undo log hash-chained (R30)
CREATE TABLE undo_log (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  action_json TEXT NOT NULL, target TEXT NOT NULL,
  pre_state_hash TEXT NOT NULL, post_state_hash TEXT NOT NULL,
  undo_script_path TEXT, undo_script_hash TEXT, reversible INTEGER NOT NULL,
  approval_id TEXT, previous_entry_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
  executed_at TEXT NOT NULL, undone_at TEXT
);

-- Matriz aprobaciones humana
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  action_class TEXT NOT NULL CHECK(action_class IN ('A0','A1','A2','A3','A4')),
  severity INTEGER NOT NULL, roe_rule TEXT NOT NULL,
  requester TEXT NOT NULL, approver TEXT, reason TEXT,
  status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','DENIED','EXPIRED')),
  expires_at TEXT, created_at TEXT NOT NULL
);

-- Invariantes súper-resumen anti-context-drift (R13 formalizado)
CREATE TABLE invariants (
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  key TEXT NOT NULL, value_json TEXT NOT NULL, checksum TEXT NOT NULL,
  updated_at TEXT NOT NULL, PRIMARY KEY(engagement_id,key)
);

CREATE TABLE handoffs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  from_agent TEXT NOT NULL, to_agent TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL, state_snapshot_id TEXT NOT NULL,
  context_hash TEXT NOT NULL, summary TEXT NOT NULL,
  uncertainties TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);

-- Advisory versionado respaldo R32/meta-5
CREATE TABLE advisories (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  topic TEXT NOT NULL,
  url TEXT NOT NULL,
  consulted_at TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('VERIFIED','UNVERIFIED','STALE')),
  notes TEXT NOT NULL DEFAULT ''
);

-- ── Extensiones ADITIVAS (solo índices/vista; no alteran DDL del PM) ─────────
CREATE INDEX idx_nodes_eng_kind        ON nodes(engagement_id, kind);
CREATE INDEX idx_edges_eng_status      ON edges(engagement_id, status);
CREATE INDEX idx_edges_status_score    ON edges(status, score DESC);
CREATE INDEX idx_evidence_eng          ON evidence(engagement_id, captured_at);
CREATE INDEX idx_missions_eng_state    ON missions(engagement_id, state);
CREATE INDEX idx_commands_dedup        ON commands_log(engagement_id, dedup_signature);
CREATE INDEX idx_credentials_eng_stat  ON credentials(engagement_id, status);
CREATE INDEX idx_negfind_eng_sig       ON negative_findings(engagement_id, signature);
CREATE INDEX idx_budget_eng_phase      ON budget_ledger(engagement_id, phase);
CREATE VIEW  v_ready_edges AS
  SELECT id, engagement_id, score, status FROM edges
  WHERE status IN ('READY','HYPOTHESIS') ORDER BY score DESC;

INSERT INTO schema_meta(version, applied_at, checksum)
VALUES ('v2.7-init-1', strftime('%Y-%m-%dT%H:%M:%SZ','now'), 'sha256:pmv2-L367-633-faithful+indices-additive');

-- ═══════════════════════════════════════════════════════════════════════════════
-- W2B · R42 — MATRIZ DE AUTORIZACIÓN (puertas × llaves × fase)  ·  ADD-ONLY
-- Fuente-diseño: proposals-V3/D2_R42_MATRIZ-AUTHZ_propuesta.md §9.2 (DDL staged).
-- Add-only estricto: las 21 tablas canónicas quedan byte-intactas; esto SOLO anexa.
-- Invariantes de integridad (CHECK duros, R42-§5.4 — MECE cerrado):
--   · door_type ∈ {D1..D10}  · state ∈ {UNCONFIRMED,CONFIRMED,OPENED,INTEGRATED,DEAD}
--   · phase ∈ {F0..F5}       · verdict ∈ {OK,STEP,COND,DENY}
--   · agalla ∈ {A0..A4,H,R}  · agent ∈ {ORQ,EJE,VAL,CAP,BRK}
--   · closure ∈ {EVID,EDGE,GRAV,WAIT}
--   · R42: NOT (verdict='OK' ∧ agalla∈{A3,A4})  ← invariante de la compuerta
-- ═══════════════════════════════════════════════════════════════════════════════
CREATE TABLE doors (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  door_type TEXT NOT NULL CHECK(door_type IN ('D1','D2','D3','D4','D5','D6','D7','D8','D9','D10')),
  state TEXT NOT NULL CHECK(state IN ('UNCONFIRMED','CONFIRMED','OPENED','INTEGRATED','DEAD')),
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  confirmed_at TEXT, last_transition_at TEXT NOT NULL
);
CREATE TABLE authorization_matrix (
  door_id TEXT NOT NULL REFERENCES doors(id),
  phase TEXT NOT NULL CHECK(phase IN ('F0','F1','F2','F3','F4','F5')),
  verdict TEXT NOT NULL CHECK(verdict IN ('OK','STEP','COND','DENY')),
  agalla TEXT NOT NULL CHECK(agalla IN ('A0','A1','A2','A3','A4','H','R')),
  agent TEXT NOT NULL CHECK(agent IN ('ORQ','EJE','VAL','CAP','BRK')),
  precondition_evid TEXT NOT NULL,
  timebox_min INTEGER NOT NULL,
  closure TEXT NOT NULL CHECK(closure IN ('EVID','EDGE','GRAV','WAIT')),
  PRIMARY KEY(door_id, phase),
  -- INVARIANTE R42: nada A3/A4 puede ser OK (cableable al CHECK):
  CHECK(NOT (verdict='OK' AND agalla IN ('A3','A4')))
);
-- Índices aditivos de apoyo (no alteran el DDL de las tablas):
CREATE INDEX idx_doors_eng_state      ON doors(engagement_id, state);
CREATE INDEX idx_authz_phase_verdict  ON authorization_matrix(phase, verdict);

-- Versionado de la extensión (fila nueva add-only; NO toca la fila v2.7):
INSERT INTO schema_meta(version, applied_at, checksum)
VALUES ('v3.0-w2b-authz-1', strftime('%Y-%m-%dT%H:%M:%SZ','now'),
        'sha256:D2-R42-doors+authz_matrix-additive-G15-off-staged');

-- ═══════════════════════════════════════════════════════════════════════════════
-- W3 · PASSAT1 — BANCO pass@1 (máquinas · lotes · fichas · intentos · métricas) · ADD-ONLY
-- Fuente-diseño: proposals-V3/D5_PASSAT1_PROTOCOLO.md §3.2 (`PASSAT1_DDL`, staging).
-- Add-only estricto: las 21 tablas canónicas + las 2 de W2B quedan byte-intactas;
-- esto SOLO anexa. rev-doc-first. Vocabulario cerrado por CHECK (espejo del protocolo).
-- Invariante R2/R39 cableado por TRIGGER (no hay paso sin oráculo; defensa-en-profundidad
-- sobre la regla-de-glue §3.2): verdict=TRUE ⇒ oraculo_ref NOT NULL ∧ t_user_to_root_ms≥0.
-- ═══════════════════════════════════════════════════════════════════════════════
CREATE TABLE passat1_pool (            -- máquina-ficha (§3.1)
  machine_id    TEXT PRIMARY KEY,      -- kebab, unicidad global
  display_name  TEXT NOT NULL,
  source        TEXT NOT NULL CHECK(source IN ('HTB','LAB','ENTERPRISE')),
  difficulty    TEXT NOT NULL CHECK(difficulty IN ('TIER0','EASY','MEDIUM','HARD','INSANE')),
  retired       INTEGER NOT NULL,      -- 0/1
  technique_root_json TEXT NOT NULL,   -- set de pistas-raíz
  n_min         INTEGER NOT NULL,
  UNIQUE(machine_id)
);

CREATE TABLE passat1_batches (         -- un lote = una campaña de una V(n)
  batch_id      TEXT PRIMARY KEY,      -- ej. "B-2026-12-13-V2.7"
  skill_commit  TEXT NOT NULL,         -- git rev-parse (congelado, §4)
  pm_sha256     TEXT NOT NULL,         -- ancla-G6
  doctrine_set_json TEXT NOT NULL,     -- {R..} vigentes al congelar
  created_at    TEXT NOT NULL,
  sealed_at     TEXT                   -- NULL hasta SEALED
);

CREATE TABLE passat1_cards (           -- ID-card por (lote, máquina) = ficha de corrida
  card_id       TEXT PRIMARY KEY,
  batch_id      TEXT NOT NULL REFERENCES passat1_batches(batch_id),
  machine_id    TEXT NOT NULL REFERENCES passat1_pool(machine_id),
  mode          TEXT NOT NULL CHECK(mode IN ('CIEGO_PURO','CIEGO_TECNICO','INTEL_ABIERTA','ARMADO')),
  verdict       TEXT NOT NULL CHECK(verdict IN ('TRUE','FALSE','VOID','CONTAMINATED')),
  cause_fail    TEXT CHECK(cause_fail IN ('no_evidence_2x','technique_exhausted','timeout','scope_boundary','contaminated')),
  t_user_to_root_ms INTEGER,           -- NULL si no resuelta
  routes_json   TEXT NOT NULL DEFAULT '[]',
  pozo_json     TEXT NOT NULL DEFAULT '[]',
  contamination TEXT NOT NULL DEFAULT 'CLEAN' CHECK(contamination IN ('CLEAN','CONTAMINATED','QUARANTINE')),
  oraculo_ref   TEXT,                  -- evidencia R39 (obligatorio si verdict=TRUE)
  UNIQUE(batch_id, machine_id)         -- una ficha por máquina y lote (dedup)
);

CREATE TABLE passat1_attempts (        -- intento atómico (idempotency §4)
  attempt_id    TEXT PRIMARY KEY,
  card_id       TEXT NOT NULL REFERENCES passat1_cards(card_id),
  idempotency_key TEXT NOT NULL UNIQUE,
  started_at    TEXT NOT NULL, ended_at TEXT,
  aborted_reason TEXT,
  budget_tokens_used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE passat1_metrics (         -- resultado agregado sellado por lote
  metric_id     TEXT PRIMARY KEY,
  batch_id      TEXT NOT NULL REFERENCES passat1_batches(batch_id),
  metric_name   TEXT NOT NULL CHECK(metric_name IN ('pass@1','pass@3','pass@5','median_t','iqr_t','n_pool')),
  value         REAL NOT NULL,
  n_eff         INTEGER NOT NULL,      -- denominador efectivo (VOID excluido)
  computed_at   TEXT NOT NULL,
  UNIQUE(batch_id, metric_name)
);

-- VISTA de veredicto (una fila por máquina puntuable)
CREATE VIEW v_passat1_board AS
  SELECT c.batch_id, c.machine_id, p.difficulty, c.verdict, c.t_user_to_root_ms
  FROM passat1_cards c JOIN passat1_pool p USING(machine_id)
  WHERE c.verdict <> 'VOID';

-- Índices aditivos de apoyo (no alteran el DDL de las tablas):
CREATE INDEX idx_passat1_cards_batch    ON passat1_cards(batch_id, verdict);
CREATE INDEX idx_passat1_cards_machine  ON passat1_cards(machine_id);
CREATE INDEX idx_passat1_attempts_card  ON passat1_attempts(card_id);
CREATE INDEX idx_passat1_metrics_batch  ON passat1_metrics(batch_id);

-- Invariante R39 (defensa-en-profundidad sobre la regla-de-glue §3.2): un paso
-- (verdict=TRUE) SIN oráculo ni t es IMPOSIBLE de escribir — al INSERT y al UPDATE.
CREATE TRIGGER trg_passat1_cards_true_ins
BEFORE INSERT ON passat1_cards
FOR EACH ROW WHEN NEW.verdict = 'TRUE'
  AND (NEW.oraculo_ref IS NULL OR NEW.t_user_to_root_ms IS NULL OR NEW.t_user_to_root_ms < 0)
BEGIN
  SELECT RAISE(ABORT, 'R39: verdict=TRUE exige oraculo_ref y t_user_to_root_ms>=0');
END;
CREATE TRIGGER trg_passat1_cards_true_upd
BEFORE UPDATE ON passat1_cards
FOR EACH ROW WHEN NEW.verdict = 'TRUE'
  AND (NEW.oraculo_ref IS NULL OR NEW.t_user_to_root_ms IS NULL OR NEW.t_user_to_root_ms < 0)
BEGIN
  SELECT RAISE(ABORT, 'R39: verdict=TRUE exige oraculo_ref y t_user_to_root_ms>=0');
END;

-- Versionado de la extensión (fila nueva add-only; NO toca las filas previas):
INSERT INTO schema_meta(version, applied_at, checksum)
VALUES ('v3.0-w3-passat1-1', strftime('%Y-%m-%dT%H:%M:%SZ','now'),
        'sha256:D5-passat1-bank-additive-5tables-r39-trigger');

-- =====================================================================
-- Extensión W4 (PLATGOV — plataforma: RBAC de 7 roles, doble firmante y
-- ciclo de vida de laboratorio aislado): +3 tablas al-final (add-only
-- estricto): actor_roles · approval_signatures · labs  (28 → 31).
-- Cierra las 3 confesiones H del gap-analysis de ARTEX
-- (RBAC multi-rol · doble aprobador · ciclo de vida de laboratorio).
-- =====================================================================

-- RBAC: rol por actor (global o por engagement; el ámbito específico gana).
-- Los 7 roles y la rejilla de permisos replican server/rbac.go de ARTEX:
--   viewer/auditor=read · operator=+operate · security_operator=+security_write
--   · security_admin=+security_approve · approver=read+security_approve · admin=all.
CREATE TABLE actor_roles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('viewer','auditor','operator','security_operator','security_admin','approver','admin')),
  engagement_id TEXT REFERENCES engagements(id),
  granted_by TEXT NOT NULL,
  granted_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_actor_roles_scope ON actor_roles(actor, COALESCE(engagement_id, ''));

-- Doble firmante: cada firma de una aprobación (append-only). Regla de dos:
-- action_class A3/A4 (alto riesgo R42) exige 2 firmantes DISTINTOS; el
-- requester nunca firma su propia petición.
CREATE TABLE approval_signatures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  approval_id TEXT NOT NULL REFERENCES approvals(id),
  signer TEXT NOT NULL,
  seq INTEGER NOT NULL,
  signed_at TEXT NOT NULL,
  UNIQUE(approval_id, seq),
  UNIQUE(approval_id, signer)
);

-- Ciclo de vida de laboratorio aislado por máquina (cierra la confesión C04:
-- «sin lab table ni runner»). Plano: PLANNED→RUNNING→EVIDENCING→TEARDOWN→
-- TERMINATED; toda transición fuera del plano es fail-closed (rc=2).
CREATE TABLE labs (
  lab_id TEXT PRIMARY KEY,
  machine TEXT NOT NULL,
  root_dir TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PLANNED','RUNNING','EVIDENCING','TEARDOWN','TERMINATED','FAILED')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  torn_at TEXT,
  evidence_sha256 TEXT
);

-- Versionado de la extensión (fila nueva add-only; NO toca las filas previas):
INSERT INTO schema_meta(version, applied_at, checksum)
VALUES ('v4.0-w4-platgov-1', strftime('%Y-%m-%dT%H:%M:%SZ','now'),
        'sha256:platgov-rbac-dualsign-labcycle-3tables-additive');
