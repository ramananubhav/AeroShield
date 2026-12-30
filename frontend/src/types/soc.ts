export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
export type TriageStatus = "OPEN" | "INVESTIGATING" | "RESOLVED" | "FALSE_POSITIVE" | string;

export interface Position {
  lat: number;
  lon: number;
  alt: number;
}

export interface TelemetrySnapshot {
  flight_mode?: string;
  armed?: boolean;
  position?: Position | null;
  relative_alt?: number | null;
  groundspeed?: number | null;
  airspeed?: number | null;
  climb_rate?: number | null;
  heading?: number | null;
  gps_quality?: { fix_type: number; satellites: number; hdop: number } | null;
  battery?: { voltage: number; current: number; remaining: number } | null;
  attitude?: { roll: number; pitch: number; yaw: number } | null;
  mission_state?: string | null;
  current_waypoint?: number | null;
  system_id?: number | null;
  component_id?: number | null;
  last_source_ip?: string | null;
  last_source_port?: number | null;
  last_source_host?: string | null;
  last_heartbeat_time?: number;
  last_event_time?: number;
}

export interface MAVEvent {
  event_id: string;
  timestamp: number;
  event_type: string;
  message_type?: string;
  source?: string;
  source_ip?: string;
  source_port?: number;
  source_host?: string;
  severity?: Severity;
  flight_mode?: string;
  armed?: boolean;
  position?: Position | null;
  system_id?: number;
  component_id?: number;
}

export interface SecurityAlert {
  alert_id: string;
  timestamp: number;
  rule_id: string;
  category: string;
  severity: Severity;
  confidence: number;
  title?: string;
  description: string;
  detection_latency_ms?: number;
  indicators?: string[];
  supporting_data?: {
    source_ip?: string;
    source_port?: number;
    source_host?: string;
    [key: string]: unknown;
  };
}

export interface TriageNote {
  timestamp: number;
  analyst: string;
  note: string;
}

export interface SOCIncident {
  incident_id: string;
  drone_id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  tactic: string;
  technique: string;
  playbook: string;
  highest_severity: Severity;
  count: number;
  open_count: number;
  first_seen: number;
  last_seen: number;
  latest_alert_id: string;
  alert_ids?: string[];
  latest_description: string;
  avg_latency_ms: number;
  source_ips: string[];
  flight_session_id?: string | null;
  flight_session_ids?: string[];
  latest_source_ip?: string | null;
  latest_source_port?: number | null;
  latest_source_host?: string | null;
  status: TriageStatus;
  lifecycle_status?: string;
  risk_score?: number;
  evidence_count?: number;
  mitre_ics?: { mapped: boolean; technique_id: string | null; technique_name?: string; tactic?: string } | null;
  analyst?: string | null;
  notes?: TriageNote[];
  persisted?: boolean;
}

export interface SourceIPRecord {
  ip: string;
  host: string;
  ports: number[];
  packet_count: number;
  alert_count: number;
  rules_triggered: string[];
  first_seen: number;
  last_seen: number;
  last_sysid?: number;
  is_attacker: boolean;
}

export interface DVDAttackSpec {
  id: string;
  name: string;
  rule_id: string;
  tactic: string;
  origin: string;
  container: string;
  target: string;
  dvd_vector?: string;
  dvd_title?: string;
  dvd_summary?: string;
  dvd_script?: string;
  detected: boolean;
  alert_count: number;
  detected_source_ips: string[];
  latest_source_ip?: string | null;
  latest_source_host?: string | null;
  latest_alert_time?: number | null;
}

export interface DVDContainerInfo {
  id: string;
  name: string;
  ip: string;
  mac?: string;
  role: string;
  image?: string;
  status?: string;
}

export interface DVDNetworkDiscovery {
  available: boolean;
  network_name: string;
  network_id?: string;
  bridge_interface?: string | null;
  bridge_exists?: boolean;
  subnet?: string;
  gateway?: string;
  capture_image?: string | null;
  containers?: DVDContainerInfo[];
}

export interface CaptureStatus {
  is_running: boolean;
  mode: "docker-bridge" | "udp-multiport" | "stopped" | string;
  bridge_interface?: string | null;
  docker_image?: string | null;
  bound_udp_ports: number[];
  packets_captured: number;
  frames_dissected: number;
  frames_deduped: number;
  events_emitted: number;
  dissect_rate_pps: number;
  proto_counts: Record<string, number>;
  last_packet_time?: number | null;
  last_error?: string | null;
  active_source?: string | null;
  dvd_network?: DVDNetworkDiscovery;
}

export interface RealtimeLogEntry {
  seq: number;
  ts: number;
  source: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  src_host: string;
  proto: string;
  magic: string;
  msgid?: number | null;
  msg_seq?: number | null;
  raw_len: number;
  sysid: number;
  compid: number;
  msg_type: string;
  event_type: string;
  summary: string;
  alert_ids: string[];
  alert_rule_ids: string[];
  highest_severity?: Severity | null;
  fields?: Record<string, unknown>;
}

export interface DVDPortSpec {
  id: string;
  service: string;
  proto: string;
  port: number;
  target: string;
  mavlink_conn?: string | null;
  role: string;
  reachable: boolean;
}

export interface DVDStageStatus {
  code: string;
  status: string;
}

export interface DVDStatusPayload {
  ports: DVDPortSpec[];
  stages?: DVDStageStatus[];
  simulator_url: string;
  companion_url: string;
  active_ids_source?: string | null;
  dvd_network?: DVDNetworkDiscovery;
}

export interface SOCSummary {
  drone_id: string;
  active_source?: string | null;
  is_running: boolean;
  total_events: number;
  event_rate_eps: number;
  total_alerts: number;
  total_incidents: number;
  incident_status: Record<string, number>;
  alerts_by_severity: Record<string, number>;
  alerts_by_rule: Record<string, number>;
  source_ips: SourceIPRecord[];
  avg_detection_latency_ms: number;
  risk_score: number;
  risk_level: Severity;
}

export interface MAVProxyModeEvent {
  t: number;
  ts: number;
  mode: string;
  armed: boolean;
}

export interface MAVProxyTelemetryPayload {
  status: {
    is_running: boolean;
    mavproxy_container_active: boolean;
    message_count: number;
    message_rate_hz: number;
    heartbeat?: { mode?: string; armed?: boolean };
    tlog_bytes: number;
  };
  series: Record<string, Record<string, number>[]>;
  latest: Record<string, Record<string, number> | null>;
  mode_events: MAVProxyModeEvent[];
}

export interface RuleStatus {
  rule_id: string;
  name: string;
  category: string;
  severity: Severity;
  level: string;
  active: boolean;
  alert_count: number;
  last_alert_time: number;
  acknowledged: boolean;
}

export interface MissionWaypoint {
  lat: number;
  lon: number;
  alt: number;
}

export interface MissionState {
  mission_state?: string | null;
  current_waypoint?: number | null;
  flight_phase?: string;
  planned_waypoints: number;
  waypoints: MissionWaypoint[];
  current_position?: { lat?: number; lon?: number; alt?: number };
  deviation_m?: number | null;
  in_deviation_episode?: boolean;
}

export interface ListenerStats {
  events_emitted?: number;
  events_dropped?: number;
  errors?: number;
  queue_size?: number;
  queue_maxsize?: number;
}

export interface StatusPayload {
  is_running: boolean;
  message_count: number;
  alert_count: number;
  flight_state: string;
  listener_uptime: number;
  listener_stats?: ListenerStats;
  capture?: CaptureStatus;
}

export interface ReplayScenarioItem {
  id: string;
  name: string;
  type: string;
}

export interface ReplayResult {
  scenario: string;
  events_processed: number;
  alerts_generated: number;
  expected_alerts: string[];
  rule_hits: Record<string, number>;
  risk_score: number;
  risk_level: Severity;
  alerts: SecurityAlert[];
  path: MissionWaypoint[];
}

export interface BenchmarkRow {
  scenario_id: string;
  scenario_name: string;
  expected_rules: string[];
  rules_hit: string[];
  accuracy: number | null;
  fpr: number | null;
  tp: number;
  fp: number;
  fn: number;
  latency_ms: number | null;
  throughput_eps: number;
  source_type: string;
}

export interface BenchmarkPayload {
  rows: BenchmarkRow[];
  total: number;
  avg_accuracy: number;
  avg_fpr: number;
  total_tp: number;
  total_fn: number;
}

export interface FlightTelemetrySample {
  timestamp: number;
  flight_mode?: string | null;
  armed: boolean | number;
  lat?: number | null;
  lon?: number | null;
  alt_amsl?: number | null;
  rel_alt?: number | null;
  vx?: number | null;
  vy?: number | null;
  vz?: number | null;
  groundspeed?: number | null;
  airspeed?: number | null;
  climb_rate?: number | null;
  heading?: number | null;
  roll?: number | null;
  pitch?: number | null;
  yaw?: number | null;
  voltage?: number | null;
  current?: number | null;
  remaining?: number | null;
  gps_fix?: number | null;
  satellites?: number | null;
  hdop?: number | null;
  current_waypoint?: number | null;
  source_ip?: string | null;
}

export interface FlightEventRecord {
  event_id: string;
  session_id?: string | null;
  drone_id: string;
  timestamp: number;
  timestamp_iso?: string | null;
  event_type: string;
  from_state?: string | null;
  to_state?: string | null;
  source: string;
  system_id?: number | null;
  severity: string;
  rule_id?: string | null;
  evidence_id?: string | null;
  summary: string;
  metadata?: Record<string, unknown>;
}

export interface FlightSession {
  session_id: string;
  drone_id: string;
  state: string;
  active: boolean;
  completed: boolean;
  incomplete_reason?: string;
  start_time: number;
  start_time_iso?: string | null;
  end_time?: number | null;
  end_time_iso?: string | null;
  duration_s: number;
  initial_mode: string;
  current_mode: string;
  max_alt_m: number;
  max_speed_ms: number;
  distance_m: number;
  telemetry_count: number;
  event_count: number;
  alert_count: number;
  peak_risk_score: number;
  milestones?: Record<string, number | null | undefined>;
}

export interface FlightStateSnapshot {
  drone_id: string;
  state: string;
  display_status: string;
  session_active: boolean;
  session_id?: string | null;
  session_label: "ACTIVE" | "NOT ACTIVE" | string;
  last_completed_session_id?: string | null;
  armed: boolean;
  flight_mode: string;
  connection_lost: boolean;
  heartbeat_age_s?: number | null;
  milestones: Record<string, number | null | undefined>;
  idle_message?: string | null;
  telemetry_metrics: {
    idle_suppressed_count: number;
    active_samples_written: number;
    max_alt_m: number;
    max_speed_ms: number;
    distance_m: number;
  };
  active_session?: FlightSession | null;
  active_telemetry?: FlightTelemetrySample[];
}

export interface FlightAnalysisReport {
  report_id?: string;
  session_id: string;
  drone_id: string;
  session_state: string;
  completed: boolean;
  duration_s: number;
  flight_modes: string[];
  mode_transitions?: {
    timestamp: number;
    from_mode?: string | null;
    to_mode: string;
    rel_alt?: number | null;
  }[];
  telemetry_summary: {
    sample_count: number;
    max_alt_m: number;
    max_speed_ms: number;
    distance_m: number;
    series: FlightTelemetrySample[];
  };
  triggered_rules: {
    rule_id: string;
    count: number;
    highest_severity: string;
    mitre_ics?: { mapped?: boolean; technique_id?: string; technique_name?: string };
  }[];
  risk_assessment: {
    peak_risk_score: number;
    average_risk_score: number;
    risk_level: string;
    progression: { timestamp: number; risk_score: number; rule_id: string; severity: string }[];
  };
  correlated_incidents: {
    incident_id: string;
    title: string;
    status: string;
    risk_score: number;
    source_ips: string[];
  }[];
  forensic_evidence_refs: {
    evidence_id: string;
    artifact_type: string;
    summary: string;
    payload_sha256: string;
  }[];
  timeline: FlightEventRecord[];
  final_security_assessment: {
    verdict: string;
    summary: string;
    recommendations: string[];
    upstream_dvd_note: string;
    read_only_guarantee: string;
  };
}

export interface RealtimePayload {
  summary: SOCSummary;
  status?: StatusPayload;
  capture?: CaptureStatus;
  telemetry: TelemetrySnapshot;
  flight?: FlightStateSnapshot;
  events: MAVEvent[];
  alerts: SecurityAlert[];
  incidents: SOCIncident[];
  sources: SourceIPRecord[];
  attacks: DVDAttackSpec[];
  rules?: RuleStatus[];
  mission?: MissionState;
  dvd_ports: DVDStatusPayload;
  mavproxy?: MAVProxyTelemetryPayload;
  telemetry_logs?: RealtimeLogEntry[];
}

export interface MetricSample {
  t: number;
  eps: number;
  risk: number;
  alerts: number;
}

export interface RuleSpecDetail {
  rule_id: string;
  name: string;
  purpose?: string;
  category?: string;
  severity?: string;
  level?: number;
  levels?: number[];
  base_confidence?: number;
  trigger_event_types?: string[];
  required_fields?: string[];
  optional_fields?: string[];
  algorithm?: string;
  thresholds?: Record<string, number>;
  normal_condition?: string;
  trigger_condition?: string;
  reason_codes?: string[];
  edge_cases?: string[];
  canonical_impl?: string;
  tactic: string;
  technique: string;
  playbook: string;
  dvd_attacks?: DVDAttackSpec[];
}

export interface TriggeredEventSnapshot {
  event_id: string;
  timestamp: number;
  event_type: string;
  message_type?: string;
  source?: string;
  source_ip?: string;
  source_port?: number;
  source_host?: string;
  system_id?: number;
  component_id?: number;
  flight_mode?: string;
  armed?: boolean;
  position?: Position | null;
  velocity?: { vx?: number; vy?: number; vz?: number } | null;
  heading?: number | null;
  gps_quality?: { fix_type?: number; satellites?: number; hdop?: number } | null;
  battery?: { voltage?: number; current?: number; remaining?: number } | null;
  attitude?: { roll?: number; pitch?: number; yaw?: number } | null;
  mission_state?: string | null;
  command?: Record<string, unknown> | null;
  raw_payload?: Record<string, unknown>;
}

export interface TriggeredAlertForensic {
  alert_id: string;
  timestamp: number;
  rule_id: string;
  category: string;
  severity: Severity;
  confidence: number;
  title?: string;
  description: string;
  detection_latency_ms?: number;
  indicators: string[];
  supporting_data: Record<string, unknown>;
  reason_codes: string[];
  supporting_features: Record<string, unknown>;
  detector_evidence: Record<string, unknown>;
  trigger_event?: TriggeredEventSnapshot | null;
  triage?: {
    status: TriageStatus;
    analyst?: string | null;
    notes?: TriageNote[];
  };
}

export interface TsharkPacketRow {
  frame: number;
  timestamp: number;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  length: number;
  msg_id: number | null;
  msg_name: string;
  sysid: number;
  compid: number;
  sequence: number;
  summary: string;
  fields: Record<string, unknown>;
  tree_text: string;
  raw_hex: string;
}

export interface ArkimeSession {
  session_id: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  packets: number;
  bytes: number;
  first_seen: number;
  last_seen: number;
  msg_names: string[];
  sysids: string[];
}

export interface ArkimeFacetBucket {
  value: string;
  count: number;
}

export interface TsharkCaptureResponse {
  tshark_available: boolean;
  lua_dissector: string;
  arkime_query?: string;
  compiled_tshark_filter?: string;
  source?: string;
  packet_count: number;
  packets: TsharkPacketRow[];
  sessions?: ArkimeSession[];
  spi_facets?: Record<string, ArkimeFacetBucket[]>;
  filter_error?: string | null;
}

export interface IncidentDetailResponse {
  incident: SOCIncident;
  rule: RuleSpecDetail;
  triggered_alerts: TriggeredAlertForensic[];
  triggered_events: TriggeredEventSnapshot[];
  packet_logs: TsharkCaptureResponse;
}

export interface TimelineBucket {
  idx: number;
  start_ts: number;
  end_ts: number;
  telemetry_count: number;
  alert_count: number;
  critical_count: number;
}

export interface ChainEvidenceRecord {
  evidence_id: string;
  seq: number;
  artifact_type: string;
  source: string;
  summary: string;
  alert_id?: string | null;
  rule_id?: string | null;
  payload_sha256: string;
  entry_hash: string;
  prev_hash: string;
  hmac_present: boolean;
  incident_ids: string[];
  flight_session_id?: string | null;
  provenance?: Record<string, unknown>;
  timestamp: number;
  timestamp_iso: string;
}

export interface ChainStep {
  stage: string;
  tab: "tshark" | "events" | "rule" | "evidence";
  status: "ok" | "pending" | string;
  count: number;
  detail: string;
}

export interface ChainAlertItem extends TriggeredAlertForensic {
  incident_id?: string;
  evidence_id?: string | null;
  flight_session_id?: string | null;
}

export interface InvestigationPivot {
  incidentId?: string | null;
  alertId?: string | null;
  sessionId?: string | null;
  srcIp?: string | null;
  ruleId?: string | null;
  query?: string;
  tab?: "events" | "tshark" | "rule" | "evidence";
  originLabel?: string;
}

export interface InvestigationChainResponse {
  pivot: {
    incident_id?: string | null;
    alert_id?: string | null;
    session_id?: string | null;
    src_ip?: string | null;
    rule_id?: string | null;
    query?: string;
    start_ts?: number | null;
    end_ts?: number | null;
  };
  timeline_buckets: TimelineBucket[];
  facets: Record<string, ArkimeFacetBucket[]>;
  incidents: SOCIncident[];
  persisted_incidents?: SOCIncident[];
  selected_incident?: SOCIncident | null;
  selected_rule?: RuleSpecDetail | null;
  risk_explanation?: Record<string, unknown>;
  alerts: ChainAlertItem[];
  telemetry: RealtimeLogEntry[];
  packet_logs: TsharkCaptureResponse;
  evidence: ChainEvidenceRecord[];
  correlation_chain: ChainStep[];
}

export interface CampaignRecord {
  campaign_id: string;
  scope: "FLIGHT_SESSION" | "IDLE_WINDOW" | string;
  flight_session_id?: string | null;
  source_ips: string[];
  rule_sequence: string[];
  unique_rules: string[];
  tactics: string[];
  incident_ids: string[];
  alert_count: number;
  highest_severity: Severity;
  peak_risk_score: number;
  first_seen: number;
  last_seen: number;
  duration_s: number;
  is_multi_stage: boolean;
  latest_description: string;
}
