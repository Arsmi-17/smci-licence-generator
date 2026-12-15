// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// A score becomes the file the drives run.
//
// This is a translator, not a template builder. showToTemplate() in
// rig_show_model.js already assembles the whole file - slave roles, positions
// with each track's sign applied, move_order_geometry, the speed block, the
// envelope, meta - and is already tested. All this does is turn a score into
// the `show` object that function expects, having worked out the timing.
//
// Two things to keep straight:
//
//   A move occupies the gap AFTER its moment. A step fires its clip as it
//   begins, so motion and picture start together at the moment's time and the
//   rig arrives during the segment that moment opened. The last moment's gap
//   runs to the end of the video.
//
//   One velocity for the whole show. The drives' contract has no per-step
//   velocity: speed.movement_speed is show-wide. So the compiler solves the
//   LOWEST velocity at which every move still fits - gentler on the belt, and
//   the deadline is the only thing that has to be met.

'use strict';

const SHOW_COMPILE_EDITOR = 'show/1';

function showCompileClock(seconds) {
    const whole = Math.max(0, Math.floor(seconds));
    const mins = Math.floor(whole / 60);
    return mins + ':' + String(whole % 60).padStart(2, '0');
}

function showCompileShapeLabel(id) {
    const found = shapeCatalogue().filter((s) => s.id === id)[0];
    return found ? found.label : 'Custom';
}

// A moment's pose, whichever way it was authored.
function showCompilePose(rig, moment) {
    const pose = moment.pose || {};
    if (pose.kind === 'custom' && Array.isArray(pose.d)) return pose.d.slice();
    return shapePose(rig, pose.shape || 'together', pose.amount || 0, pose.nudge || {});
}

// The gap a moment's move has to work in. The last one runs to the end of the
// video; a video with no duration gives it nothing, which is reported rather
// than guessed at.
function showCompileGap(score, index) {
    const moments = score.moments || [];
    const next = moments[index + 1];
    const end = next ? next.at_s : Number((score.video || {}).duration_s);
    if (!Number.isFinite(end)) return 0;
    return Math.round((end - moments[index].at_s) * 1000) / 1000;
}

function showCompileMoments(score, rig, calibration, velocity) {
    const moments = score.moments || [];
    const poses = moments.map((m) => showCompilePose(rig, m));
    const home = showHomePose(rig);
    return moments.map((moment, i) => {
        const gap = showCompileGap(score, i);
        // A moment means "at this time, start moving TO this shape, and be
        // standing in it before the next moment". So the move this moment
        // owns is the one INTO its own pose, and it occupies the gap after
        // the moment. The first moment starts from home, because that is
        // where the rig is when the video starts. Pairing a gap with the
        // move into the NEXT pose instead would size this step's delay by a
        // move the next step commands, and every cut after the first
        // unequal pair would drift.
        const from = i === 0 ? home : poses[i - 1];
        const to = poses[i];
        const distance = Math.max.apply(null, to.map((v, p) => Math.abs(v - from[p])));
        const seconds = distance > 0 && velocity > 0
            ? timeMove(distance, velocity, calibration) : 0;
        const spent = seconds === null ? 0 : seconds;
        // Two moments sharing a time, or out of order, is blocking whether or
        // not the rig has anywhere to go: the drives would be told to start
        // two steps at once. The last moment is exempt - its gap runs to the
        // end of the video, and a video that ends on the last cut is fine.
        const crowded = i + 1 < moments.length && !(gap > 0);
        // No velocity fits, so nothing fits. Without this a move reads as
        // comfortable whenever the solver has already given up.
        const unmoved = distance > 0 && !(velocity > 0);
        return {
            id: moment.id,
            at_s: moment.at_s,
            gap: gap,
            distance: Math.round(distance * 1e6) / 1e6,
            seconds: seconds === null ? null : Math.round(seconds * 1000) / 1000,
            delay: Math.round(Math.max(0, gap - spent) * 1000) / 1000,
            crowded: crowded,
            blocking: crowded || unmoved ||
                (distance > 0 && (seconds === null || seconds > gap - TIME_SETTLE_S + 1e-9))
        };
    });
}

// The lowest velocity that gets every move inside its own gap.
function showCompileVelocity(score, rig, calibration, cap) {
    const ceiling = cap > 0 ? cap : TIME_CAP_DEFAULT;
    const fits = (v) => showCompileMoments(score, rig, calibration, v)
        .every((m) => !m.blocking);
    if (!fits(ceiling)) return null;
    let lo = 1;
    let hi = ceiling;
    if (fits(lo)) return lo;
    for (let i = 0; i < 40; i++) {
        const mid = Math.round((lo + hi) / 2);
        if (mid === lo || mid === hi) break;
        if (fits(mid)) hi = mid;
        else lo = mid;
    }
    return hi;
}

function showCompileProblems(score, rig, calibration, cap) {
    const moments = score.moments || [];
    const out = [];
    // Steps run in order from the instant the show is armed, so nothing in
    // the template carries the first moment's time. A score that opens at
    // 0:37 would start moving at 0:00 and land every cue 37 s early, with
    // nothing on screen to say so.
    if (moments.length && moments[0].at_s > 0.0005) {
        out.push({
            moment: moments[0].id, kind: 'no-start', blocking: true,
            text: 'This show does not say where the rig stands when the video ' +
                  'starts - the first moment is at ' +
                  showCompileClock(moments[0].at_s) +
                  '. Add a moment at 0:00 for the opening shape.'
        });
    }
    moments.forEach((moment, i) => {
        const where = showCompileClock(moment.at_s);
        showPoseProblems(rig, showCompilePose(rig, moment)).forEach((problem) => {
            out.push({ moment: moment.id, kind: problem.kind, blocking: true,
                       text: where + ' - ' + problem.text });
        });
    });
    const velocity = showCompileVelocity(score, rig, calibration, cap);
    const ceiling = cap > 0 ? cap : TIME_CAP_DEFAULT;
    showCompileMoments(score, rig, calibration, velocity || ceiling)
        .forEach((m, i) => {
            if (!m.blocking) return;
            const next = moments[i + 1];
            const span = next ? showCompileClock(next.at_s) : 'the end';
            if (m.crowded) {
                out.push({
                    moment: m.id, kind: 'no-gap', blocking: true,
                    text: showCompileClock(m.at_s) + ' and ' + span +
                          ' - these two moments leave no time between them. ' +
                          'The rig cannot be in two shapes at once.'
                });
                return;
            }
            const needs = m.seconds === null
                ? 'cannot be predicted from this rig’s measurements'
                : 'needs ' + m.seconds.toFixed(2) + ' s';
            out.push({
                moment: m.id, kind: 'too-slow', blocking: true,
                text: showCompileClock(m.at_s) + ' to ' + span + ' - the move ' +
                      needs + ' but only ' + m.gap.toFixed(2) +
                      ' s is available. Shorten how far it goes, or widen the gap.'
            });
        });
    return out;
}

function showCompile(score, rig, calibration, cap) {
    const velocity = showCompileVelocity(score, rig, calibration, cap);
    const problems = showCompileProblems(score, rig, calibration, cap);
    if (velocity === null) return { template: null, problems: problems, velocity: null };

    const timed = showCompileMoments(score, rig, calibration, velocity);
    const show = showNew(score.name);
    show.velocity = velocity;
    show.acceleration = Math.round(velocity / 2);
    show.deceleration = Math.round(velocity / 2);
    // A moment is its own step, including the first: the opening pose is a
    // moment like any other, so no separate Home All is prepended.
    show.include_home = false;
    show.steps = (score.moments || []).map((moment, i) => ({
        // `moment.pose || {}`, as showCompilePose does: a score out of
        // browser storage can be missing a pose, and this threw a TypeError
        // where the problem list handled the same score cleanly.
        name: showCompileClock(moment.at_s) + ' ' +
              ((moment.pose || {}).kind === 'custom'
                  ? 'Custom' : showCompileShapeLabel((moment.pose || {}).shape)),
        kind: 'move',
        d: showCompilePose(rig, moment),
        deg: new Array(showPillarCount(rig)).fill(0),
        delay: timed[i].delay,
        move_order: 'dynamic',
        move_order_list: [],
        // Empty in the cloud: clip paths exist only once SMCI has sliced the
        // video, so nothing here claims a file that is not on disk.
        clip: '',
        oscValue: ''
    }));

    const template = showToTemplate(rig, show);
    template.template.meta.editor = SHOW_COMPILE_EDITOR;
    template.template.meta.show = JSON.parse(JSON.stringify(score));
    return { template: template, problems: problems, velocity: velocity };
}

// Where the rig is at time t on the video's clock.
//
// The same trapezoid, at the same solved velocity, that goes into the
// template - which is the only reason a simulation here means anything about
// what the hardware will do. A linear interpolation would look fine and lie.
function showCompilePoseAt(score, rig, calibration, velocity, t) {
    const moments = score.moments || [];
    if (!moments.length) return [];
    const poses = moments.map((m) => showCompilePose(rig, m));
    const home = showHomePose(rig);
    // Before the show starts the rig is at home, wherever the opening moment
    // asks it to go.
    if (t <= moments[0].at_s) return home.slice();

    let at = 0;
    for (let i = 0; i < moments.length; i++) {
        if (moments[i].at_s <= t) at = i;
    }
    // The segment a moment opens carries the move into that moment's shape.
    const from = at === 0 ? home : poses[at - 1];
    const to = poses[at];

    const distance = Math.max.apply(null, from.map((v, p) => Math.abs(to[p] - v)));
    if (!(distance > 0)) return to.slice();

    const samples = timeSamples(calibration);
    const scale = samples.length ? timeScale(distance, samples) : 0;
    const total = scale > 0
        ? timeProfile(distance, velocity, velocity / 2, velocity / 2, scale) : 0;
    const elapsed = t - moments[at].at_s;
    if (!(total > 0) || elapsed >= total) return to.slice();

    // How far the furthest pillar has got, as a fraction, from the profile
    // itself: the time to cover a part-distance is monotonic in that
    // distance, so bisecting it gives the fraction travelled.
    let lo = 0;
    let hi = 1;
    for (let i = 0; i < 24; i++) {
        const mid = (lo + hi) / 2;
        const covered = timeProfile(distance * mid, velocity, velocity / 2,
                                    velocity / 2, scale);
        if (covered > elapsed) hi = mid;
        else lo = mid;
    }
    const fraction = (lo + hi) / 2;
    return from.map((v, p) => rigClean(v + (to[p] - v) * fraction));
}
