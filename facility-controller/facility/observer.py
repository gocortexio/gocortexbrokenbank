# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turns plant changes into state_change and alarm events, and emits telemetry.

A change of one of SIS-01's points carries its operation and value (the
plant's Change.detail): sis_trip, sis_reset, sis_demand, sis_bypass, sis_key,
sis_switch, sis_mode, sis_parameter, sis_force, sis_channel,
sis_vote_deviation, sis_signature, sis_suppression, sis_command, or set for
an output, a relay, a final element or a first out. Every other change is a
set."""

ALARM_POINTS = ("alarm_state", "temp_alarm")
ALARM_STATE_NAMES = {0: "cleared", 1: "entry_delay", 2: "intrusion"}
# AL-100's exit delay (3) is the panel arming, not an alarm: its start and
# its end (back to NORMAL) are state_change events, operation set, and an
# intrusion from it (a 24-hour zone) is an alarm as from NORMAL.
ALARM_EXIT_DELAY = 3


class PlantObserver:
    def __init__(self, plant, emitter, points):
        self.plant = plant
        self.emitter = emitter
        self.points = {p["name"]: p for p in points}

    def on_change(self, change):
        point = self.points.get(change.point)
        if point is None or point["kind"] == "sensor":
            return  # sensors drift constantly; telemetry reports them
        fields = dict(
            protocol=change.protocol, point=change.point,
            point_label=point["label"], old_value=change.old,
            new_value=change.new, source_ip=change.source_ip,
            outcome="applied", simulated=change.simulated, actor=change.actor)
        arming = change.point == "alarm_state" and (
            change.new == ALARM_EXIT_DELAY or (change.old == ALARM_EXIT_DELAY and change.new == 0))
        if change.point in ALARM_POINTS and not arming:
            if change.point == "alarm_state":
                fields["operation"] = ALARM_STATE_NAMES.get(change.new, "changed")
            else:
                fields["operation"] = "raised" if change.new else "cleared"
            self.emitter.emit("alarm", **fields)
            return
        detail = getattr(change, "detail", None) or {}
        if detail.get("value") is not None:
            fields["value"] = detail["value"]
        self.emitter.emit("state_change", operation=detail.get("operation") or "set", **fields)

    def telemetry(self, startup=False):
        """One snapshot of every point. Booleans are 0 or 1.

        The plant keeps no state across a restart of its process: every
        command and setpoint goes back to its configured default. The first
        snapshot after a start therefore has operation "startup" rather than
        "snapshot", so a rule that follows the plant through state_change
        events knows to take its values afresh from this one."""
        snapshot = {}
        for name, value in self.plant.snapshot().items():
            snapshot[name] = round(value, 2) if isinstance(value, float) else value
        return self.emitter.emit("telemetry", operation="startup" if startup else "snapshot",
                                 protocol="internal", value=snapshot,
                                 simulated=True, actor="plant")
