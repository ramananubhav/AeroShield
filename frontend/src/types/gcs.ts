export type GcsWaypointAction = "WAYPOINT" | "TAKEOFF" | "LAND" | "LOITER" | "RETURN_TO_LAUNCH";
export type GcsPayloadTask =
  | "SURVEILLANCE"
  | "MAPPING"
  | "RECONNAISSANCE"
  | "DELIVERY"
  | "INSPECTION"
  | "SEARCH_AND_RESCUE";
export type GcsDtoStatus =
  | "DRAFT"
  | "SUBMITTED"
  | "APPROVED"
  | "ASSIGNED"
  | "ACTIVE"
  | "COMPLETED"
  | "ABORTED";
export type GcsCommandKind =
  | "ARM"
  | "DISARM"
  | "TAKEOFF"
  | "HOLD"
  | "RETURN_TO_LAUNCH"
  | "LAND"
  | "START_MISSION"
  | "PAUSE_MISSION"
  | "AUTOPILOT_FLY";

export interface GcsWaypoint {
  seq: number;
  lat: number;
  lon: number;
  alt_agl_m: number;
  speed_mps: number;
  action: GcsWaypointAction;
}

export interface GcsMissionMetrics {
  ground_distance_m: number;
  distance_3d_m: number;
  flight_time_s: number;
  cumulative_ascent_m: number;
  cumulative_descent_m: number;
  max_altitude_agl_m: number;
  waypoint_count: number;
  segment_count: number;
}

export interface GcsSavedMission {
  id: string;
  name: string;
  waypoints: GcsWaypoint[];
  rtl_after: boolean;
  metrics: GcsMissionMetrics;
  valid: boolean;
  updated_at: number;
}

export interface GcsGeoBounds {
  south_deg: number;
  north_deg: number;
  west_deg: number;
  east_deg: number;
}

export interface GcsDto {
  dto_id: string;
  task_name: string;
  operator_callsign: string;
  assigned_vehicle: string | null;
  payload_task: GcsPayloadTask;
  status: GcsDtoStatus;
  valid_from: string;
  valid_until: string;
  operational_area: GcsGeoBounds;
  problems: string[];
  valid: boolean;
  within_time_window: boolean;
}

export interface GcsGeofence {
  id: string;
  name: string;
  shape: "POLYGON" | "CIRCLE";
  purpose: "KEEP_IN" | "KEEP_OUT";
  floor_m: number;
  ceiling_m: number;
  margin_m: number;
  enabled: boolean;
  vertices: [number, number][];
  center: [number, number] | null;
  radius_m: number;
}

export interface GcsGeofenceStatus {
  breaches: { fence_id: string; name: string; purpose: string; reason: string }[];
  warnings: { fence_id: string; name: string; purpose: string; distance_m: number }[];
  route_conflicts: { wp_seq: number; fence_id: string; name: string; reason: string }[];
}

export interface GcsCommandRecord {
  id: string;
  ts: number;
  command: string;
  accepted: boolean;
  outcome: string;
  message: string;
  connection: string;
  source_system: number;
}

export interface GcsHomePosition {
  lat: number;
  lon: number;
  alt: number;
}

export interface GcsMissionProgress {
  phase: string;
  current_waypoint_seq: number | null;
  active_index: number | null;
  total_waypoints: number;
  flight_mode: string | null;
  armed: boolean;
}

export interface GcsDvdMissionSummary {
  id: string;
  name: string;
  filename: string;
  path: string;
  source: string;
  waypoint_count: number;
  center: [number, number];
  default_alt_m: number;
  metrics: GcsMissionMetrics;
}

export interface GcsStatePayload {
  mission: {
    name: string;
    source?: string;
    waypoints: GcsWaypoint[];
    rtl_after: boolean;
    uploaded: boolean;
    home?: GcsHomePosition | null;
    metrics: GcsMissionMetrics;
    problems: string[];
    valid: boolean;
    distance_to_wp1_m?: number | null;
  };
  mission_progress?: GcsMissionProgress;
  home?: GcsHomePosition | null;
  dto: GcsDto;
  geofences: GcsGeofence[];
  geofence_status: GcsGeofenceStatus;
  saved_missions: GcsSavedMission[];
  dvd_missions?: GcsDvdMissionSummary[];
  commands: GcsCommandRecord[];
  active_connection: string | null;
  fc_connections: string[];
  enums: {
    waypoint_actions: GcsWaypointAction[];
    payload_tasks: GcsPayloadTask[];
    command_kinds: GcsCommandKind[];
  };
}
