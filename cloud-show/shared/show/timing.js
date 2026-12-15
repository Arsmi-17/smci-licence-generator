// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// How long a move really takes.
//
// The rig is timed on real runs: every completed template writes a
// {distance, duration, velocity, accel, decel} row into config.json. Solving
// for the scale between drive units and metres lets one trapezoidal profile
// predict every other move, which is why these numbers track the hardware
// instead of guessing at it.
//
// A classic script on purpose: smci/tests/jsharness.py concatenates script
// files and evaluates against the globals they define, which is how the rig
// model is already tested. An ES module cannot be loaded that way.
//
// Nothing here returns NaN. A calibration that cannot support a prediction
// gets `null`, because a wrong number on screen is worse than no number.

'use strict';

const TIME_CAP_DEFAULT = 300000;   // drive units/s, when config names no ceiling
const TIME_SETTLE_S = 0.5;         // a step finishes this far before its cut

// One trapezoid, or a triangle for a move too short to reach cruise.
function timeProfile(distance, velocity, accel, decel, scale) {
    if (!(distance > 0) || !(scale > 0)) return 0;
    const v = velocity * scale;
    const a = accel * scale;
    const d = (decel || accel) * scale;
    if (!(v > 0) || !(a > 0) || !(d > 0)) return 0;
    const tAccel = v / a;
    const tDecel = v / d;
    const dAccel = 0.5 * a * tAccel * tAccel;
    const dDecel = 0.5 * d * tDecel * tDecel;
    if (distance >= dAccel + dDecel) {
        return tAccel + tDecel + (distance - dAccel - dDecel) / v;
    }
    const peak = Math.sqrt(2 * distance * a * d / (a + d));
    return peak / a + peak / d;
}

// Bisection for the scale that reproduces one measured run.
function timeScaleFor(distance, duration, velocity, accel, decel) {
    // decel is guarded as strictly as the rest. Without this a negative one
    // made timeProfile return 0 at every scale, the doubling loop never ran,
    // and the bisection handed back about 5e-13 - a "usable" sample that
    // predicted a 2 m move at 29 million seconds. A row that cannot be
    // fitted has to be dropped, not fitted badly.
    const slowing = (decel === undefined || decel === null || decel === 0)
        ? accel : decel;
    if (!(distance > 0) || !(duration > 0) || !(velocity > 0) || !(accel > 0) ||
        !(slowing > 0)) {
        return 0;
    }
    const at = (k) => timeProfile(distance, velocity, accel, slowing, k);
    let lo = 0;
    let hi = 1;
    while (at(hi) > duration && hi < 1e6) hi *= 2;
    if (hi >= 1e6) return 0;
    for (let i = 0; i < 40; i++) {
        const mid = (lo + hi) / 2;
        if (at(mid) > duration) lo = mid;
        else hi = mid;
    }
    return (lo + hi) / 2;
}

// The usable rows only. A row with a zero or negative figure is dropped
// rather than poisoning the median.
function timeSamples(calibration) {
    const rows = (calibration && calibration.samples) || [];
    if (!Array.isArray(rows)) return [];
    return rows.map((row) => {
        const distance = Number(row.distance);
        const duration = Number(row.duration);
        const velocity = Number(row.velocity);
        const accel = Number(row.accel);
        const decel = Number(row.decel || row.accel);
        return {
            distance: distance, duration: duration, velocity: velocity,
            accel: accel, decel: decel,
            scale: timeScaleFor(distance, duration, velocity, accel, decel)
        };
    }).filter((row) => row.scale > 0);
}

// The scale to use at this distance: the median of the samples nearest it,
// preferring any within 2%, so a measured distance answers with its own run.
function timeScale(distance, samples) {
    if (!samples.length) return 0;
    const sorted = samples
        .map((s) => Object.assign({ diff: Math.abs(s.distance - distance) }, s))
        .sort((a, b) => a.diff - b.diff);
    const near = sorted[0].diff <= Math.max(0.02, distance * 0.02);
    const chosen = near
        ? sorted.filter((s) => s.diff <= sorted[0].diff + Math.max(0.001, distance * 0.001))
        : sorted.slice(0, 3);
    const scales = chosen.map((s) => s.scale).sort((a, b) => a - b);
    const mid = Math.floor(scales.length / 2);
    return scales.length % 2 ? scales[mid] : (scales[mid - 1] + scales[mid]) / 2;
}

// Accel and decel are velocity/2, the convention both existing simulators
// already use, so a predicted second here means the same as one there.
function timeMove(distance, velocity, calibration) {
    if (!(distance > 0)) return 0;
    const samples = timeSamples(calibration);
    if (!samples.length) return null;
    const scale = timeScale(distance, samples);
    if (!(scale > 0)) return null;
    const seconds = timeProfile(distance, velocity, velocity / 2, velocity / 2, scale);
    return seconds > 0 ? seconds : null;
}

// The lowest velocity that gets there in time, or null when the cap cannot.
// Lowest rather than fastest: a slower move is a gentler one on the belt,
// and the deadline is the only thing that has to be met.
function timeSolveVelocity(distance, seconds, calibration, cap) {
    const ceiling = cap > 0 ? cap : TIME_CAP_DEFAULT;
    if (!(distance > 0)) return 0;
    if (!(seconds > 0)) return null;
    if (!timeSamples(calibration).length) return null;
    const fits = (v) => {
        const t = timeMove(distance, v, calibration);
        return t !== null && t <= seconds;
    };
    if (!fits(ceiling)) return null;
    let lo = 1;
    let hi = ceiling;
    if (fits(lo)) return lo;
    for (let i = 0; i < 40; i++) {
        const mid = (lo + hi) / 2;
        if (fits(mid)) hi = mid;
        else lo = mid;
    }
    return Math.ceil(hi);
}
