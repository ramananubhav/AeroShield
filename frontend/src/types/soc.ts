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
  latest_description: string;
  avg_latency_ms: number;
  source_ips: string[];
  latest_source_ip?: string | null;
  latest_source_port?: number | null;
  latest_source_host?: string | null;
  status: TriageStatus;
  analyst?: string | null;
  notes?: TriageNote[];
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
  detected: boolean;
  alert_count: number;
  detected_source_ips: string[];
  latest_source_ip?: string | null;
  latest_source_host?: string | null;
  latest_alert_time?: number | null;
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

export interface DVDStatusPayload {
  ports: DVDPortSpec[];
  simulator_url: string;
  companion_url: string;
  active_ids_source?: string | null;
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

export interface RealtimePayload {
  summary: SOCSummary;
  status?: StatusPayload;
  telemetry: TelemetrySnapshot;
  events: MAVEvent[];
  alerts: SecurityAlert[];
  incidents: SOCIncident[];
  sources: SourceIPRecord[];
  attacks: DVDAttackSpec[];
  rules?: RuleStatus[];
  mission?: MissionState;
  dvd_ports: DVDStatusPayload;
  mavproxy?: MAVProxyTelemetryPayload;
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
