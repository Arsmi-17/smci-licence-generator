// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// A show on a rig: its steps as poses, the checks that stop a pose or a move
// the rig cannot do, and the template file the drives run. Pure - nothing
// here touches the page - so every rule is tested under node.
//
// A pose is `d`: one number per pillar in cable order (pillar 1 first), in
// meters along its track, positive toward end b. A motor only knows its own
// sign, which comes from the track's + arrow and is applied only when the
// file is written (rigSavedFromD).

const SHOW_EDITOR = 'rig/1';
const SHOW_OVERLAP_M = 0.001;     // footprints may touch; 1 mm more is a collision
const SHOW_END_MARGIN_M = 0.02;   // kept clear at each end of a track
const SHOW_SAMPLE_MS = 20;        // how finely a move is replayed
// How far a drive's reading may sit from the value it was sent to. A settled
// axis reads a few encoder counts either side of its target, far under a
// micron each; 20 um covers that with room to spare.
const SHOW_READING_M = 0.00002;
// Up to this many slaves every pattern of readings is tried (2^n of them).
// Past it, a fixed sample of 4096, so a large rig still answers in time.
const SHOW_EXHAUSTIVE_SLAVES = 12;

// What the builder starts a template with, so a show from either editor runs
// the same until somebody changes it.
function showNew(name) {
    return {
        name: name || '',
        velocity: 120000,
        acceleration: 60000,
        deceleration: 60000,
        rotation_velocity: 4000,
        rotation_acceleration: 2000,
        rotation_deceleration: 2000,
        slave_delay_ms: 30,
        simultaneous: false,
        include_home: true,
        home_delay: 2,
        osc_default: true,
        keep_meta: {},
        steps: []
    };
}

function showPillarCount(rig) {
    return rigPillars(rig).length;
}

function showStepName(step, i) {
    const name = step && step.name ? String(step.name).trim() : '';
    return name || `Step ${i + 1}`;
}

// A new step starts where the last one left the rig, as in the builder: the
// next pose is usually a change from the last one, not from home.
function showNewStep(show, rig) {
    const last = show.steps[show.steps.length - 1];
    return {
        name: 'Step ' + (show.steps.length + 1),
        kind: 'move',
        d: last ? last.d.slice() : new Array(showPillarCount(rig)).fill(0),
        deg: last && last.deg ? last.deg.slice() : new Array(showPillarCount(rig)).fill(0),
        delay: 2,
        move_order: 'dynamic',
        move_order_list: [],
        clip: '',
        oscValue: ''
    };
}

// A slider has one motor per pillar and slave = pillar number - 1, so the
// saved array is the pose in pillar order with each track's sign applied.
function showSavedFromPose(rig, d) {
    return rigPillars(rig).map((p, i) => rigSavedFromD(rig.tracks[p.track], d[i] || 0));
}

function showPoseFromSaved(rig, saved) {
    return rigPillars(rig).map((p, i) => rigDFromSaved(rig.tracks[p.track], saved[i] || 0));
}

// Each pillar's footprint along its track, in meters from end a.
function showFootprints(rig, d) {
    const half = rig.pillar_width_m / 2;
    return rigPillars(rig).map((p, i) => {
        const s = p.home_s + (d[i] || 0);
        return { number: p.number, track: p.track, lo: rigClean(s - half), hi: rigClean(s + half) };
    });
}

// Where a track's pillars may go. The margin keeps them off the end stops,
// except where the rig itself parks a pillar closer: home is always legal.
function showTrackLimits(rig, ti) {
    const track = rig.tracks[ti];
    const half = rig.pillar_width_m / 2;
    const homes = rigHomes(rig, track);
    return {
        lo: Math.min(SHOW_END_MARGIN_M, Math.min(...homes) - half),
        hi: Math.max(track.length_m - SHOW_END_MARGIN_M, Math.max(...homes) + half)
    };
}

// Pillars on different tracks never meet, whatever their numbers say.
function showCollide(a, b) {
    return a.track === b.track &&
        Math.min(a.hi, b.hi) - Math.max(a.lo, b.lo) > SHOW_OVERLAP_M + 1e-9;
}

// What stops this pose being saved, worded for the person posing it.
function showPoseProblems(rig, d) {
    const feet = showFootprints(rig, d);
    const limits = rig.tracks.map((_, ti) => showTrackLimits(rig, ti));
    const out = [];
    feet.forEach(f => {
        const lim = limits[f.track];
        if (f.lo < lim.lo - 1e-9 || f.hi > lim.hi + 1e-9) {
            out.push({ kind: 'end', pillars: [f.number],
                       text: `Pillar ${f.number} runs past the end of ${rig.tracks[f.track].name}` });
        }
    });
    for (let i = 0; i < feet.length; i++) {
        for (let j = i + 1; j < feet.length; j++) {
            if (showCollide(feet[i], feet[j])) {
                out.push({ kind: 'overlap', pillars: [feet[i].number, feet[j].number],
                           text: `Pillars ${feet[i].number} and ${feet[j].number} overlap` });
            }
        }
    }
    return out;
}

// ===== moves =====

function showFirstCollision(feet) {
    for (let i = 0; i < feet.length; i++) {
        for (let j = i + 1; j < feet.length; j++) {
            if (showCollide(feet[i], feet[j])) {
                return { i, j, pillars: [feet[i].number, feet[j].number] };
            }
        }
    }
    return null;
}

// Which of the two ran up behind the other. `lo` stands nearer the track's 0
// mark; goLo and goHi are how far each travels, positive away from that mark.
function showCrossingCloser(goLo, goHi, lo, hi) {
    // Both travelling the same way: the one behind runs up on the one ahead.
    if (goLo > 0 && goHi > 0) return lo;
    if (goLo < 0 && goHi < 0) return hi;
    // Only one of them moves: it is the one that closed the gap.
    if (goHi === 0) return lo;
    if (goLo === 0) return hi;
    // Driving at each other: name the one that covers more ground.
    return Math.abs(goLo) >= Math.abs(goHi) ? lo : hi;
}

// The facts behind a collision, read off the replay that found it: which
// pillar closed on which, what head start the one in front had, and how much
// room the two began the move with. showCrossingWhy puts them into words.
function showCrossingFacts(rig, move, hit, tMs) {
    const pillars = rigPillars(rig);
    const at = k => pillars[k].home_s + move.from[k];
    // `lo` is the one nearer the track's 0 mark when the move starts.
    const [lo, hi] = at(hit.i) <= at(hit.j) ? [hit.i, hit.j] : [hit.j, hit.i];
    const follower = showCrossingCloser(move.to[lo] - move.from[lo],
                                       move.to[hi] - move.from[hi], lo, hi);
    const leader = follower === lo ? hi : lo;
    // A slave the order never names carries -1: it stands still, so it is at
    // its place from the first moment.
    const off = k => Math.max(0, move.start[k]);
    return {
        t_ms: tMs,
        pillars: hit.pillars,
        follower: pillars[follower].number,
        leader: pillars[leader].number,
        head_start_ms: rigClean(off(leader) - off(follower)),
        gap_m: rigClean(Math.max(0, at(hi) - at(lo) - rig.pillar_width_m))
    };
}

// Why they met, and what to do about it. Both ends of the move were clean
// before the replay ran, so the one that closed the gap can only have done it
// by setting off first: a pillar that starts no earlier than the one in front,
// and travels no further, never catches it.
function showCrossingWhy(hit, step) {
    const room = hit.gap_m <= SHOW_OVERLAP_M
        ? 'they start with no room between them'
        : `they start ${hit.gap_m.toFixed(2)} m apart`;
    const why = hit.head_start_ms > 0
        ? `Pillar ${hit.follower} sets off ${(hit.head_start_ms / 1000).toFixed(2)} s before ` +
          `pillar ${hit.leader} and closes on it; ${room}.`
        : `Pillar ${hit.follower} closes on pillar ${hit.leader} as they move; ${room}.`;
    // There is a button for this now; it works the order out from the track
    // and sets it. The hand version is still named, for a step where the
    // order is being kept deliberately.
    const fix = `Press "Work out a safe order", or start pillar ${hit.leader} before ` +
                `pillar ${hit.follower} yourself, or leave room between them at the start.`;
    return { why, fix };
}

// The orders a move's slaves may start in. A defined list is exact: the drive
// runs it as written. Without one the drive works an order out from what its
// encoders read, and a reading a hair either side of the saved value can tip
// one of that function's ties - so every order a reading within
// SHOW_READING_M could produce is returned, the exact one first.
function showStartOrders(rig, fromD, toD, step) {
    const from = showSavedFromPose(rig, fromD);
    const to = showSavedFromPose(rig, toD);
    const list = Array.isArray(step.move_order_list) ? step.move_order_list : [];
    if (step.move_order === 'define' && list.length) return [rigNormalizeMoveOrder(to.length, list)];

    const n = from.length;
    const orders = new Map();
    const add = order => {
        const key = order.join(',');
        if (!orders.has(key)) orders.set(key, order);
    };
    const read = up => rigRuntimeMoveOrder(
        from.map((v, i) => v + (up(i) ? SHOW_READING_M : -SHOW_READING_M)), to);
    // Both rules the drives may use. A rig running a build that has not
    // learned move_order_geometry yet orders by the position rule below; one
    // that has orders along the track. The editor cannot know which build a
    // show will meet, so a step has to be clean under either.
    add(showOrderAlongTracks(rig, fromD, toD));
    add(rigRuntimeMoveOrder(from, to));
    if (n <= SHOW_EXHAUSTIVE_SLAVES) {
        for (let m = 0; m < (1 << n); m++) add(read(i => (m >> i) & 1));
    } else {
        // A fixed sequence (xorshift32), so a show always gets the same answer.
        let x = 2463534242;
        const bit = () => {
            x ^= x << 13; x >>>= 0;
            x ^= x >>> 17;
            x ^= x << 5; x >>>= 0;
            return x & 1;
        };
        for (let k = 0; k < 4096; k++) {
            const ups = Array.from({ length: n }, bit);
            add(read(i => ups[i]));
        }
    }
    return [...orders.values()];
}

// One move as the drives run it: each slave setting off `staggerMs` after the
// one before it in `order`, each on the calibrated trapezoid. The crossing
// check samples it and the Simulate tab plays it, so what is drawn is what
// was judged.
function showMoveProfile(rig, fromD, toD, order, staggerMs, params) {
    const n = showPillarCount(rig);
    const from = [];
    const to = [];
    for (let i = 0; i < n; i++) {
        from.push(fromD[i] || 0);
        to.push(toD[i] || 0);
    }
    const start = new Array(n).fill(-1);
    order.forEach((slave, k) => {
        // The drive starts a slave the first time the order names it.
        if (start[slave] < 0) start[slave] = k * staggerMs;
    });
    const dist = from.map((v, i) => Math.abs(to[i] - v));
    let end = 0;
    for (let i = 0; i < n; i++) end = Math.max(end, start[i] + rigMoveDurationMs(dist[i], params));
    return { from, to, start, dist, params, end_ms: end };
}

// Where every pillar is `tMs` into a move, as a displacement along its track.
function showPoseDuring(move, tMs) {
    return move.from.map((v, i) => {
        const way = move.to[i] >= v ? 1 : -1;
        return v + way * rigDistanceAt(move.dist[i], move.params, tMs - move.start[i]);
    });
}

// One start order, replayed. Returns the first moment two pillars on one
// track touch, or null.
function showReplayOrder(rig, fromD, toD, order, slaveDelayMs, params) {
    const pillars = rigPillars(rig);
    const half = rig.pillar_width_m / 2;
    const move = showMoveProfile(rig, fromD, toD, order, slaveDelayMs, params);
    for (let t = 0; t <= move.end_ms + SHOW_SAMPLE_MS; t += SHOW_SAMPLE_MS) {
        const d = showPoseDuring(move, t);
        const feet = pillars.map((p, i) => {
            const s = p.home_s + d[i];
            return { number: p.number, track: p.track, lo: s - half, hi: s + half };
        });
        const hit = showFirstCollision(feet);
        if (hit) return showCrossingFacts(rig, move, hit, t);
    }
    return null;
}

// Replays a move as the drives run it, under every start order they may pick
// (showStartOrders), and returns the earliest moment two pillars on one track
// touch, or null. Poses clean at both ends can still collide on the way: a
// pillar that sets off early drives into a neighbour that has not moved yet.
function showMoveCollision(rig, fromD, toD, step, slaveDelayMs, params) {
    let first = null;
    showStartOrders(rig, fromD, toD, step).forEach(order => {
        const hit = showReplayOrder(rig, fromD, toD, order, slaveDelayMs, params);
        if (hit && (!first || hit.t_ms < first.t_ms)) first = hit;
    });
    return first;
}

// A turning screen sweeps a circle of half its width about its pillar. A
// neighbour whose footprint reaches into that circle is in the way of the
// turn. It warns rather than blocks: the screens may pass at different
// heights, and only whoever built the rig knows whether they do.
function showSweepProblems(rig, show, i) {
    const step = show.steps[i];
    if (!showIsTurn(step)) return [];
    const before = showFacingAt(show, i - 1);
    const d = showPoseAt(show, i);
    const pillars = rigPillars(rig);
    const half = rig.pillar_width_m / 2;
    const reach = showScreenWidth(rig) / 2;
    const out = [];
    pillars.forEach((p, k) => {
        const from = before[k] || 0;
        const to = (step.deg || [])[k] || 0;
        if (from === to) return;
        const centre = p.home_s + (d[k] || 0);
        pillars.forEach((q, j) => {
            if (j === k || q.track !== p.track) return;
            const gap = Math.abs((q.home_s + (d[j] || 0)) - centre) - half;
            if (gap >= reach) return;
            const pair = p.number < q.number ? [p.number, q.number] : [q.number, p.number];
            if (out.some(o => o.pillars[0] === pair[0] && o.pillars[1] === pair[1])) return;
            out.push({
                kind: 'sweep', severity: 'warn', pillars: pair,
                text: `Pillar ${pair[0]}'s screen sweeps into pillar ${pair[1]} as it turns`,
                fix: 'Turn it less, or leave more room between the pillars in the ' +
                     'step before this one.'
            });
        });
    });
    return out;
}

// The screen's width, with the designer's default for a rig written by hand.
// rig_sim_model.js reads the same fields; it loads later, and the checks here
// are tested without it.
function showScreenWidth(rig) {
    const w = (rig.screen || {}).width_m;
    return typeof w === 'number' && w > 0 ? w : 0.5;
}

// Everything that blocks saving. A pose is checked first, and the move into it
// is replayed only when both its ends are clean - a collision at the end is
// already reported. Operations runs shows in a loop, so the move from the last
// step back to the start (through Home, when the show has one) is replayed as
// well. `step` is the index of the step being moved into; -1 is Home. On a
// machine that was never calibrated every move is timed at a flat 600 ms, so a
// collision found there is marked `estimated`.
function showProblems(rig, show, calibration) {
    const params = rigSimParams(calibration, show.velocity, show.acceleration, false);
    const home = new Array(showPillarCount(rig)).fill(0);
    // A turn holds the pose it was left in, so it has no pose of its own to
    // check and nothing for the crossing replay to run.
    const poses = show.steps.map(step => (showIsTurn(step) ? [] : showPoseProblems(rig, step.d)));
    const out = [];
    const replay = (fromD, toD, step, index, label) => {
        const hit = showMoveCollision(rig, fromD, toD, step, showStaggerMs(show), params);
        if (!hit) return;
        const words = showCrossingWhy(hit, step);
        out.push({
            step: index, kind: 'crossing', pillars: hit.pillars, t_ms: hit.t_ms,
            estimated: !params,
            text: `Pillars ${hit.pillars[0]} and ${hit.pillars[1]} collide ` +
                  `${(hit.t_ms / 1000).toFixed(2)} s into ${label}`,
            why: words.why, fix: words.fix
        });
    };
    // Where each step's move starts: the pose the last move left, not the step
    // before it, which may only have turned.
    const before = [];
    let held = home;
    show.steps.forEach((step, i) => {
        before.push(held);
        if (!showIsTurn(step)) held = step.d;
    });
    show.steps.forEach((step, i) => {
        if (showIsTurn(step)) {
            showSweepProblems(rig, show, i).forEach(p => out.push(Object.assign({ step: i }, p)));
            return;
        }
        poses[i].forEach(p => out.push(Object.assign({ step: i }, p)));
        const fromClean = !showPoseProblems(rig, before[i]).length;
        if (!poses[i].length && fromClean) {
            replay(before[i], step.d, step, i, showStepName(step, i));
        }
    });
    const n = show.steps.length;
    const lastPose = held;
    const firstMove = show.steps.findIndex(step => !showIsTurn(step));
    if (n && !showPoseProblems(rig, lastPose).length) {
        if (show.include_home) {
            // The Home step carries no order of its own; the drive works one out.
            replay(lastPose, home, { move_order: 'dynamic' }, -1, 'the Home step');
        } else if (firstMove >= 0 && !poses[firstMove].length) {
            replay(lastPose, show.steps[firstMove].d, show.steps[firstMove], firstMove,
                   showStepName(show.steps[firstMove], firstMove) + ' as the show loops');
        }
    }
    return out;
}

// ===== posing =====

const SHOW_SNAP_M = 0.1;         // a drag lands on 10 cm, as every NPCI pose does
const SHOW_FINE_SNAP_M = 0.01;   // with Shift held

// Which way is out along a track, as a sign on d: away from its 0 mark, the
// way rigHomes packs the pillars. A 0 in the middle looks toward b.
function showOutward(track) {
    return track.length_m - track.zero_m >= track.zero_m ? 1 : -1;
}

// Where a plan point falls along a track, in meters from end a.
function showAlongTrack(track, xy) {
    const u = rigTrackDir(track);
    return rigClean((xy[0] - track.a[0]) * u[0] + (xy[1] - track.a[1]) * u[1]);
}

function showHomePose(rig) {
    return new Array(showPillarCount(rig)).fill(0);
}

// A drag of the chosen pillars: each moves `outward` meters away from its own
// track's 0 mark, so one gesture spreads two tracks at once. The distance is
// snapped, then held so no chosen pillar passes its end stop. `start` is the
// pose the drag began from, so a long drag never drifts. Overlap is not
// prevented: it is drawn, it blocks saving, and dragging through it is how a
// pose gets fixed.
function showDragPose(rig, start, chosen, outward, snap) {
    const pillars = rigPillars(rig);
    const half = rig.pillar_width_m / 2;
    let lo = -Infinity;
    let hi = Infinity;
    chosen.forEach(i => {
        const p = pillars[i];
        const lim = showTrackLimits(rig, p.track);
        const o = showOutward(rig.tracks[p.track]);
        const cur = start[i] || 0;
        const dMin = lim.lo + half - p.home_s;
        const dMax = lim.hi - half - p.home_s;
        lo = Math.max(lo, o > 0 ? dMin - cur : cur - dMax);
        hi = Math.min(hi, o > 0 ? dMax - cur : cur - dMin);
    });
    if (!chosen.length || lo > hi + 1e-9) return start.slice();
    const snapped = snap > 0 ? Math.round(outward / snap) * snap : outward;
    const delta = Math.min(hi, Math.max(lo, snapped));
    const out = start.slice();
    chosen.forEach(i => {
        out[i] = rigClean((start[i] || 0) + delta * showOutward(rig.tracks[pillars[i].track]));
    });
    return out;
}

// The pillars between the first and last on a track, spaced evenly between
// them; those two stay put. Drag the outermost pillar out and press Spread,
// and the track fans the way NPCI's shows do.

// A drag on a pillar's turn handle: the angle from the pillar's centre to the
// pointer, measured against the track's front, so a handle dragged straight
// out toward the audience is square on. Snapped, held to the rig's limit, and
// applied to every chosen pillar at once.
function showDragFacing(rig, deg, chosen, track, centre, to, snapDeg) {
    const back = rigBackSide(track);
    const base = Math.atan2(-back[1], -back[0]);
    const at = Math.atan2(to[1] - centre[1], to[0] - centre[0]);
    const raw = (at - base) * 180 / Math.PI;
    // The short way round, so a drag past the side does not spin the screen.
    const wrapped = ((raw + 180) % 360 + 360) % 360 - 180;
    const snapped = snapDeg > 0 ? Math.round(wrapped / snapDeg) * snapDeg : wrapped;
    const range = showTurnRange(rig);
    const held = rigClean(Math.min(range.max, Math.max(range.min, snapped)));
    const out = (deg || []).slice();
    (chosen || []).forEach(i => { out[i] = held; });
    return out;
}

function showSpreadEvenly(rig, d, ti) {
    const on = rigPillars(rig)
        .map((p, i) => ({ i, slot: p.slot, home_s: p.home_s, track: p.track }))
        .filter(p => p.track === ti)
        .sort((x, y) => x.slot - y.slot);
    const out = d.slice();
    const last = on.length - 1;
    if (last < 2) return out;
    const at = p => p.home_s + (d[p.i] || 0);
    const from = at(on[0]);
    const to = at(on[last]);
    on.forEach((p, k) => {
        if (k > 0 && k < last) out[p.i] = rigSnap(from + (to - from) * k / last - p.home_s, 0.001);
    });
    return out;
}

// "Same as the step before". The first step's step before is home.
function showSameAsPrevious(show, i, rig) {
    return i > 0 ? show.steps[i - 1].d.slice() : showHomePose(rig);
}

// ===== typing a pose =====
// A pillar can be typed as well as dragged (the user, 2026-09-13). The box
// holds the value the file and the drives hold, so the track's + arrow decides
// which way a typed number moves the pillar.

// Only a plain decimal: Number() alone would also take '0x10', '1e3' and
// 'Infinity', none of which anyone means as a position.
const SHOW_TYPED_NUMBER = /^[+-]?(\d+(\.\d*)?|\.\d+)$/;

// The pose with pillar i moved to the typed value, or null when the text is
// not a number or there is no pillar i. A value past the end or overlapping
// is kept: it is drawn red and blocks Save, the same as a drag.
function showTypedPose(rig, d, i, text) {
    const t = String(text === undefined || text === null ? '' : text).trim();
    if (!SHOW_TYPED_NUMBER.test(t)) return null;
    const p = rigPillars(rig)[i];
    if (!p) return null;
    const next = d.slice();
    next[i] = rigDFromSaved(rig.tracks[p.track], Number(t));
    return next;
}

// How far a track's pillars can move together, in the values the file holds.
function showTrackRange(rig, ti) {
    const track = rig.tracks[ti];
    const t = showTravel(rig, ti);
    const ends = [rigSavedFromD(track, -t.toward_a), rigSavedFromD(track, t.toward_b)];
    return { min: rigClean(Math.min(...ends)), max: rigClean(Math.max(...ends)) };
}

// ===== the step list =====
// Every change returns a new show, so the page can compare what it sent with
// what it has.

function showSetStep(show, i, change) {
    const steps = show.steps.slice();
    steps[i] = Object.assign({}, steps[i], change);
    return Object.assign({}, show, { steps });
}

function showAddStep(show, rig) {
    const steps = show.steps.concat([showNewStep(show, rig)]);
    return { show: Object.assign({}, show, { steps }), index: steps.length - 1 };
}

// "The same again": a copy keeps everything, its video and OSC value
// included, as the builder's Copy does.
function showCopyStep(show, i) {
    const src = show.steps[i];
    const copy = Object.assign({}, src, {
        d: src.d.slice(),
        move_order_list: (src.move_order_list || []).slice()
    });
    const steps = show.steps.slice();
    steps.splice(i + 1, 0, copy);
    return { show: Object.assign({}, show, { steps }), index: i + 1 };
}

function showDeleteStep(show, i) {
    const steps = show.steps.filter((_, k) => k !== i);
    return { show: Object.assign({}, show, { steps }), index: Math.min(i, steps.length - 1) };
}

function showMoveStep(show, i, dir) {
    const j = i + dir;
    if (j < 0 || j >= show.steps.length) return { show, index: i };
    const steps = show.steps.slice();
    [steps[i], steps[j]] = [steps[j], steps[i]];
    return { show: Object.assign({}, show, { steps }), index: j };
}

// ===== timing =====

// The gap the drives leave between one slave starting and the next: none
// when a show starts its pillars together.
function showStaggerMs(show) {
    return show.simultaneous ? 0 : show.slave_delay_ms;
}

// Each step as it will run: the move, then its wait. The first step is timed
// from home, as when a show is started. A readout: on an uncalibrated PC the
// move is the builder's placeholder, and says so.
function showStepTimes(rig, show, calibration) {
    const params = rigSimParams(calibration, show.velocity, show.acceleration, false);
    // A turn runs on the rotation axes, which the machine calibrates apart.
    const turnParams = rigSimParams(calibration, show.rotation_velocity, show.rotation_acceleration, true);
    return show.steps.map((step, i) => {
        const turn = showIsTurn(step);
        const use = turn ? turnParams : params;
        const from = turn ? showSavedFromFacing(rig, showFacingAt(show, i - 1))
                          : showSavedFromPose(rig, i ? showPoseAt(show, i - 1) : showHomePose(rig));
        const to = turn ? showSavedFromFacing(rig, step.deg) : showSavedFromPose(rig, step.d);
        return {
            move_ms: Math.round(rigStepMoveTimeMs(from, to, use, rig.product, showStaggerMs(show))),
            wait_ms: Math.round((Number(step.delay) || 0) * 1000),
            estimated: !use
        };
    });
}

// ===== turning =====

// A step either moves the pillars or turns them, as the drives run it: a
// 'rotation' step sends the rotation axes only, so the pillars stay where the
// last move left them, and a 'movement' step leaves the facings alone.
function showIsTurn(step) {
    return !!step && step.kind === 'turn';
}

// The pose in force at step i: its own, or the one the last move set.
function showPoseAt(show, i) {
    for (let k = Math.min(i, show.steps.length - 1); k >= 0; k--) {
        if (!showIsTurn(show.steps[k])) return show.steps[k].d.slice();
    }
    const n = show.steps.length ? show.steps[0].d.length : 0;
    return new Array(n).fill(0);
}

// The facing in force at step i, in degrees: its own, or the last turn's.
function showFacingAt(show, i) {
    for (let k = Math.min(i, show.steps.length - 1); k >= 0; k--) {
        if (showIsTurn(show.steps[k])) return (show.steps[k].deg || []).slice();
    }
    const n = show.steps.length ? (show.steps[0].deg || []).length : 0;
    return new Array(n).fill(0);
}

// Degrees on every screen here, belt travel in the file.
function showSavedFromFacing(rig, deg) {
    return (deg || []).map(v => rigTurnMeters(v));
}

function showFacingFromSaved(rig, rot) {
    return (rot || []).map(v => rigTurnDeg(v));
}

function showTurnRange(rig) {
    const limit = rigTurnLimitDeg(rig);
    return { min: -limit, max: limit };
}

// A typed facing: a new deg list, or null when the text is not a number or
// asks for more turn than the rig has.
function showTypedFacing(rig, deg, i, text) {
    const raw = String(text === undefined || text === null ? '' : text).trim();
    if (!SHOW_TYPED_NUMBER.test(raw)) return null;
    const value = Number(raw);
    const range = showTurnRange(rig);
    if (value < range.min || value > range.max) return null;
    const out = (deg || []).slice();
    out[i] = value;
    return out;
}

// The builder's rotation block, so a show from either editor drives the
// rotation axes the same way.
function showRotationSpeed(show) {
    return {
        velocity: Math.round(show.rotation_velocity || 4000),
        acceleration: Math.round(show.rotation_acceleration || 2000),
        deceleration: Math.round(show.rotation_deceleration || 2000),
        csp_max_step: 50
    };
}

// ===== saving =====

// Worded for the box. oscValueField decides what is written; this only says
// aloud that a value it will drop is being dropped.
function showOscHint(value) {
    const text = value === undefined || value === null ? '' : String(value).trim();
    if (text === '' || Number.isInteger(Number(text))) return '';
    return 'Not a whole number: this step will send nothing';
}

// What Save does with the problems found. Everything blocks, except a
// crossing found on a PC that was never calibrated: its times are a guess
// that mostly over-reports, so the author is asked instead (the user's
// call, 2026-09-12).
function showSaveVerdict(show, problems) {
    const blocking = [];
    const asking = [];
    const warning = [];
    if (!String(show.name || '').trim()) blocking.push({ kind: 'name', text: 'Name the show' });
    if (!show.steps.length) blocking.push({ kind: 'steps', text: 'Add a step' });
    problems.forEach(p => {
        // Only a warning says so; everything else blocks, as it always has.
        if (p.severity === 'warn') warning.push(p);
        else if (p.kind === 'crossing' && p.estimated) asking.push(p);
        else blocking.push(p);
    });
    return { blocking, asking, warning };
}

function showSaveLabel(verdict) {
    const n = verdict.blocking.length;
    if (n) {
        return { text: `Fix ${n} problem${n === 1 ? '' : 's'} to save`, disabled: true,
                 title: verdict.blocking[0].text };
    }
    if (verdict.asking.length) {
        return { text: 'Save show…', disabled: false, title: verdict.asking[0].text + ' (an estimate)' };
    }
    return { text: 'Save show', disabled: false, title: '' };
}

// The builder's rule, so a show saved from either editor lands in the same file.
function showFilenameFor(name) {
    return String(name || '').trim().replace(/[^a-zA-Z0-9_-]/g, '_') + '.json';
}

// Back to the file it came from, unless the show was renamed.
function showSaveFilename(show, loadedFile, loadedName) {
    if (loadedFile && String(show.name || '').trim() === String(loadedName || '').trim()) {
        return loadedFile;
    }
    return showFilenameFor(show.name);
}

// Why the show cannot be posed or saved right now, or '' when it can.
function showLock(rig, show, guessing) {
    const problems = rigProblems(rig);
    if (problems.length) return 'Fix the rig first: ' + problems[0];
    const n = showPillarCount(rig);
    const off = show.steps.find(s => s.d.length !== n);
    if (off) {
        return `The rig has ${n} pillars; this show was posed on ${off.d.length}. ` +
               'Put the rig back to edit the show';
    }
    if (guessing) return 'Check the guessed rig on the Rig tab and confirm it before posing';
    return '';
}

// ===== the saved file =====

// How far a track's pillars can move each way from home before one reaches the
// limits showTrackLimits sets. Older editors pose inside what the file
// advertises, so it must never offer them more than these checks allow.
function showTravel(rig, ti) {
    const track = rig.tracks[ti];
    const half = rig.pillar_width_m / 2;
    const homes = rigHomes(rig, track);
    const lim = showTrackLimits(rig, ti);
    return {
        toward_a: rigClean(Math.max(0, Math.min(...homes) - half - lim.lo)),
        toward_b: rigClean(Math.max(0, lim.hi - (Math.max(...homes) + half)))
    };
}

// The furthest any pillar can be told to go each way, in saved values: the
// pair the file's left_end_position and right_end_position carry for the rig.
function showEnvelope(rig) {
    let maxLeft = 0;
    let maxRight = 0;
    rig.tracks.forEach((track, ti) => {
        const t = showTravel(rig, ti);
        // Saved values run along the + arrow.
        const up = track.plus === 'toward_b' ? t.toward_b : t.toward_a;
        const down = track.plus === 'toward_b' ? t.toward_a : t.toward_b;
        maxLeft = Math.max(maxLeft, up);
        maxRight = Math.min(maxRight, -down);
    });
    return { maxLeft: rigClean(maxLeft), maxRight: rigClean(maxRight) };
}

// The keys today's builder writes into meta, derived from the rig. Simple UI
// reads several for its pillar view (product, pillar_count, pillar_width_m,
// second_dim_m, max_left_m, max_right_m, max_rotation_m, track_size_m) and the
// builder reads the rest. `kept` is the meta the template already had.
function showLegacyMeta(rig, kept) {
    const env = showEnvelope(rig);
    const starts = rig.tracks.map(track => {
        if (track.home === 'centred') return 'center';
        // The builder's 'left' rail parks at its start and + drives back toward
        // it; its 'right' rail parks at its start and + drives away from it.
        const zeroEnd = track.zero_m <= track.length_m / 2 ? 'a' : 'b';
        return track.plus === 'toward_' + zeroEnd ? 'left' : 'right';
    });
    // The rig does not know a pillar's depth; a template that recorded one
    // keeps it, and only one that never did gets the builder's default.
    const depth = (kept || {}).second_dim_m;
    return {
        product: rig.product,
        track_size_m: rigClean(Math.max(...rig.tracks.map(t => t.length_m))),
        pillar_count: showPillarCount(rig),
        pillar_width_m: rig.pillar_width_m,
        second_dim_m: Number.isFinite(depth) ? depth : 0.5,
        max_left_m: env.maxLeft,
        max_right_m: env.maxRight,
        max_rotation_m: rig.product === 'hmrs' ? rigTurnMeters(rigTurnLimitDeg(rig)) : 0,
        slave_count: rigSlaves(rig).count,
        start_positions: starts,
        start_position: starts[0],
        track_distances: rig.tracks.map((_, ti) => {
            const t = showTravel(rig, ti);
            return rigClean(Math.max(t.toward_a, t.toward_b));
        }),
        separate_tracks: rig.tracks.length > 1,
        track_count: rig.tracks.length,
        pillars_per_track: rig.tracks[0].pillars,
        inverse_slave_order: rig.product === 'hmrs' ? !rig.rotation_first : false
    };
}

// The file the drives run: the same shape the builder writes, so the motor
// process, Operations and Simple UI read it as they always have. A Move +
// Rotate show writes a 'movement' step for a move and a 'rotation' step for a
// turn, each with its own position set, exactly as the builder does. Only
// meta grows, with the rig it was posed on.
function showToTemplate(rig, show) {
    if (rig.product !== 'hmrs_slider' && rig.product !== 'hmrs') {
        throw new Error('Only HMRS Slider and Move + Rotate shows can be saved yet');
    }
    const turns = rig.product === 'hmrs';
    const slaves = rigSlaves(rig);
    const env = showEnvelope(rig);
    // One home position per movement slave, which is one per pillar.
    const positions = { home_pos_M: new Array(showPillarCount(rig)).fill(0) };

    const steps = [];
    if (show.include_home) {
        steps.push({ name: 'Home All', type: 'home', position: 'home_pos_M', delay: show.home_delay });
    }
    let moves = 0;
    let rotations = 0;
    show.steps.forEach((step, i) => {
        const turn = turns && showIsTurn(step);
        const key = turn ? 'rot_' + (++rotations) : 'pos_' + (++moves);
        positions[key] = turn ? showSavedFromFacing(rig, step.deg) : showSavedFromPose(rig, step.d);
        const moveOrder = step.move_order || 'dynamic';
        // A turn carries no order and no stagger: the drives read neither from
        // a rotation step, and writing them would be a claim about a move.
        const moving = turn ? {} : {
            move_order: moveOrder,
            move_order_list: moveOrder === 'define'
                ? showOrderToSlaves(rig, step.move_order_list) : undefined,
            is_simultaneous: !!show.simultaneous,
            slave_delay_ms: show.slave_delay_ms,
            is_individual_step_delay: false
        };
        steps.push(Object.assign({
            name: showStepName(step, i),
            type: turn ? 'rotation' : 'movement',
            position: key,
            delay: step.delay
        }, moving, step.clip ? { clip: step.clip } : {}, oscValueField(step.oscValue)));
    });

    const speed = {
        movement_speed: {
            // Whole numbers: configure_speed sends each with int.to_bytes,
            // and a fraction skips the drive, which keeps its old speed.
            velocity: Math.round(show.velocity),
            acceleration: Math.round(show.acceleration),
            deceleration: Math.round(show.deceleration),
            csp_max_step: 100
        }
    };
    if (turns) speed.rotation_speed = showRotationSpeed(show);

    return {
        speed,
        slaves,
        positions,
        move_order_geometry: showOrderGeometry(rig),
        template: {
            name: show.name,
            description: '',
            // What kinds of axis this file drives, as TEMPLATE_README defines
            // it: a rig with rotation axes is 'both', and every screen that
            // prints the mode reads it from here.
            operation_mode: turns ? 'both' : 'movement',
            is_simultaneous: !!show.simultaneous,
            slave_delay_ms: show.slave_delay_ms,
            left_end_position: env.maxLeft,
            right_end_position: env.maxRight,
            meta: Object.assign({}, show.keep_meta, showLegacyMeta(rig, show.keep_meta), {
                rig: rig.name,
                rig_copy: JSON.parse(JSON.stringify(rig)),
                editor: SHOW_EDITOR
            }),
            oscDefault: !!show.osc_default,
            steps
        }
    };
}

// A move order is picked in pillars and stored in slaves. On a Move + Rotate
// rig those are different motors - the pairs interleave - so an order written
// in pillar numbers would stagger the rotation axes and leave the ones that
// move to start together. template_builder.js maps it the same way, in
// tplMapMoveOrderForSave and tplMapMoveOrderForEdit.
function showOrderToSlaves(rig, list) {
    const order = Array.isArray(list) ? list : [];
    if (rig.product !== 'hmrs') return order.slice();
    return order.map(i => hmrsMovementSlave(i, !rig.rotation_first));
}

// Back the other way. A slave that carries the rotation axis is not a pillar
// and is dropped; showSaveWouldChange refuses such a file, so this only ever
// drops one on a rig the file does not match.
function showOrderToPillars(rig, list) {
    const order = Array.isArray(list) ? list : [];
    if (rig.product !== 'hmrs') return order.slice();
    return order.map(i => hmrsPillarOfMovementSlave(i, !rig.rotation_first))
                .filter(i => i >= 0);
}

// What the drives need to order a move without hitting anything, in their own
// units. calculate_move_order is handed one reading per slave and nothing
// else, and every slave reads 0 at its own home - so it cannot tell which
// pillars share a track, how far apart they stand, or which of two is in
// front. This says so, once, in the file.
//
// `home_offset_m` carries the track's + direction already (it is the pillar's
// place along the track, signed the way the file's positions are signed), so
// the rig adds one number and needs no notion of a zero mark, a cable end or
// a sign: along the track is home_offset_m + the value that slave reads.
function showOrderGeometry(rig) {
    const pillars = rigPillars(rig);
    const movement = rigSlaves(rig).movement_slaves || [];
    const tracks = rig.tracks.map((track, ti) => {
        const mine = pillars.map((p, i) => i).filter(i => pillars[i].track === ti);
        return {
            slaves: mine.map(i => movement[i]),
            home_offset_m: mine.map(i => rigClean(rigSign(track) * pillars[i].home_s))
        };
    });
    return { pillar_width_m: rig.pillar_width_m, tracks };
}

// ===== opening a template =====

// A saved template read back as a show on `rig`. Throws when the file cannot
// be posed on it, with a reason the page can show.
function showFromTemplate(cfg, rig) {
    if (rig.product !== 'hmrs_slider' && rig.product !== 'hmrs') {
        throw new Error('Only HMRS Slider and Move + Rotate shows open here yet');
    }
    const tpl = (cfg && cfg.template) || {};
    const speed = (cfg && cfg.speed && cfg.speed.movement_speed) || {};
    const rot = (cfg && cfg.speed && cfg.speed.rotation_speed) || {};
    const positions = (cfg && cfg.positions) || {};
    const n = showPillarCount(rig);
    const steps = [];
    let home = null;
    (tpl.steps || []).forEach(s => {
        if (s.type === 'home') {
            home = home || s;
            return;
        }
        const turn = s.type === 'rotation';
        const saved = positions[s.position];
        const count = Array.isArray(saved) ? saved.length : 0;
        if (count !== n) {
            throw new Error(`${s.name || 'A step'} has ${count} positions; the rig has ${n} pillars`);
        }
        // A step of one kind holds whatever the other kind last set: the
        // drives leave those axes where they are.
        const last = steps[steps.length - 1];
        const heldPose = last ? last.d.slice() : new Array(n).fill(0);
        const heldFacing = last ? last.deg.slice() : new Array(n).fill(0);
        steps.push({
            name: s.name || `Step ${steps.length + 1}`,
            kind: turn ? 'turn' : 'move',
            d: turn ? heldPose : showPoseFromSaved(rig, saved),
            deg: turn ? showFacingFromSaved(rig, saved) : heldFacing,
            // A delay of 0 is a real choice; only a missing one takes the
            // drives' own default (motor_process: step.get('delay', 1.0)).
            delay: Number.isFinite(s.delay) ? s.delay : 1,
            move_order: s.move_order || 'dynamic',
            move_order_list: showOrderToPillars(rig, s.move_order_list),
            clip: s.clip || '',
            oscValue: stepOscValue(s)
        });
    });
    return {
        name: tpl.name || '',
        velocity: speed.velocity || 120000,
        acceleration: speed.acceleration || 60000,
        deceleration: speed.deceleration || 60000,
        // The builder's rotation defaults, for a file that names none.
        rotation_velocity: rot.velocity || 4000,
        rotation_acceleration: rot.acceleration || 2000,
        rotation_deceleration: rot.deceleration || 2000,
        // What the drives use when the file says nothing
        // (motor_process: template.get('slave_delay_ms', 10) and
        // template.get('is_simultaneous', True)), so opening and re-saving
        // an old file never changes how it runs.
        slave_delay_ms: Number.isFinite(tpl.slave_delay_ms) ? tpl.slave_delay_ms : 10,
        simultaneous: tpl.is_simultaneous === undefined ? true : !!tpl.is_simultaneous,
        include_home: !!home,
        // A show with no Home step keeps 2 for when one is ticked on; a Home
        // step that names no delay waits what the drives wait for it.
        home_delay: home ? (Number.isFinite(home.delay) ? home.delay : 1) : 2,
        osc_default: templateSendsDefaultOsc(tpl),
        // Written back on save, so a key a later editor adds is never lost.
        keep_meta: Object.assign({}, tpl.meta || {}),
        steps
    };
}

// A rig guessed from a template that predates this editor, read the way the
// builder reads it: tracks side by side, end a on the left, + to the left, the
// cable entering where each rail starts. The old model cannot describe a rig
// like the NPCI L, which is the reason for this editor, so the page shows the
// guess as unconfirmed until the author has checked every + arrow and cable.
function rigInferFromTemplate(cfg) {
    const tpl = (cfg && cfg.template) || {};
    const meta = tpl.meta || tpl.ui_setup || tpl.setup || {};
    const product = meta.product || 'hmrs_slider';
    if (product !== 'hmrs_slider' && product !== 'hmrs') {
        throw new Error('Matrix templates move to this editor in a later phase');
    }
    const slaveCount = (cfg.slaves && cfg.slaves.count) || 1;
    // Move + Rotate drives each pillar with two motors, so a template that
    // never recorded pillar_count has half as many pillars as slaves. The
    // builder's own fallback reads every slave as a pillar there.
    const pillars = parseInt(meta.pillar_count, 10) ||
        (product === 'hmrs' ? Math.max(1, Math.floor(slaveCount / 2)) : slaveCount);
    const width = parseFloat(meta.pillar_width_m) || 1;
    const separate = !!meta.separate_tracks;
    const trackCount = separate ? (parseInt(meta.track_count, 10) || 1) : 1;
    const perTrack = separate
        ? (parseInt(meta.pillars_per_track, 10) || Math.max(1, Math.floor(pillars / trackCount)))
        : pillars;
    const leftEnd = tpl.left_end_position || 0;
    const rightEnd = tpl.right_end_position || 0;
    const maxLeft = meta.max_left_m !== undefined ? meta.max_left_m : Math.max(leftEnd, rightEnd);
    const maxRight = meta.max_right_m !== undefined ? meta.max_right_m : Math.min(leftEnd, rightEnd);
    const size = meta.track_size_m !== undefined
        ? meta.track_size_m
        : Math.max(pillars * width + Math.abs(maxLeft) + Math.abs(maxRight), pillars * width + 2);
    const starts = Array.isArray(meta.start_positions)
        ? meta.start_positions
        : (meta.start_position !== undefined ? [meta.start_position] : []);

    const rig = rigDefault((tpl.name || 'Template') + ' rig', product);
    rig.pillar_width_m = width;
    rig.rotation_first = product === 'hmrs' ? !showRotationSecond(cfg) : true;
    if (product === 'hmrs') {
        // max_rotation_m is how far the builder let a pillar turn.
        const limit = rigTurnDeg(parseFloat(meta.max_rotation_m) || 0);
        rig.turn_deg = limit > 0 ? limit : RIG_TURN_DEFAULT_DEG;
    }
    let remaining = pillars;
    let x = 0;
    for (let t = 0; t < trackCount && remaining > 0; t++) {
        const count = t === trackCount - 1 ? remaining : Math.min(perTrack, remaining);
        remaining -= count;
        const raw = starts.length === 1 ? starts[0] : starts[t];
        const start = raw === 'left' || raw === 'right' ? raw : 'center';
        // An old rail can record less track than its pillars need; the guess
        // grows to fit them, so it can be saved once it is confirmed.
        const length = rigClean(Math.max(size, count * width));
        const track = rigNewTrack(rig, [x, 0]);
        Object.assign(track, {
            length_m: length,
            pillars: count,
            // The builder's rule: positive is left, and end a is the left end.
            plus: 'toward_a',
            zero_m: start === 'right' ? length : (start === 'center' ? rigClean(length / 2) : 0),
            home: start === 'center' ? 'centred' : 'packed',
            cable_in: start === 'right' ? 'b' : 'a',
            front: 'right'
        });
        rig.tracks.push(track);
        x = rigClean(x + length + 1);
    }
    return rig;
}

// ===== which editor a template opens in =====

const SHOW_CLASSIC_WORDS = { matrix: 'Matrix' };

function showTemplateEditor(cfg) {
    const tpl = (cfg && cfg.template) || {};
    const meta = tpl.meta || {};
    const editor = String(meta.editor || '').trim().toLowerCase();
    if (editor.startsWith('rig')) return 'rig';
    if (editor.startsWith('classic')) return 'classic';
    if (meta.rig_copy && typeof meta.rig_copy === 'object') return 'rig';
    return '';
}

// The product a template was made for. A file too old to say is read from its
// slaves: a Move + Rotate show lists rotation slaves.
function showTemplateProduct(cfg) {
    const tpl = (cfg && cfg.template) || {};
    const meta = tpl.meta || tpl.ui_setup || tpl.setup || {};
    if (meta.product) return String(meta.product);
    const rot = cfg && cfg.slaves && cfg.slaves.rotation_slaves;
    return Array.isArray(rot) && rot.length ? 'hmrs' : 'hmrs_slider';
}

// What the drives will work out for step `i`, so the panel can show it
// instead of leaving it to be guessed: the order they start the pillars in,
// whether they read the move as spreading or converging, and whether a
// reading a hair either way could give a different order. Null for a turn,
// which sends every rotation axis at once, and for a step that is not there.
function showDynamicPlan(rig, show, i) {
    const step = (show.steps || [])[i];
    if (!step || showIsTurn(step)) return null;
    // The pose the last move left, which is where the drives will be standing.
    const fromD = i > 0 ? showPoseAt(show, i - 1) : showHomePose(rig);
    // What a rig running this build does: the show carries its layout, so the
    // drives can see who is in front. And what one that has not been updated
    // does: it has no layout, so it falls back to the position rule.
    const along = showOrderAlongTracks(rig, fromD, step.d);
    const legacy = rigRuntimeMoveOrder(showSavedFromPose(rig, fromD),
                                       showSavedFromPose(rig, step.d));
    // A slave that stands still is named last and goes nowhere; what the
    // panel shows is who sets off, in the order they do.
    const moves = k => Math.abs((step.d[k] || 0) - (fromD[k] || 0)) > 0.0001;
    const named = list => list.filter(moves).map(k => k + 1);
    const orders = showStartOrders(rig, fromD, step.d, { move_order: 'dynamic' });
    return {
        order: along,
        pillars: along.map(k => k + 1),
        moving: named(along),
        // Null when both rules start them the same way, which is most of the
        // time - there is nothing to warn about then.
        legacy: named(legacy).join() === named(along).join() ? null : named(legacy),
        spreading: rigMoveIsSpreading(showSavedFromPose(rig, fromD),
                                      showSavedFromPose(rig, step.d)),
        // One order means the readings cannot tip the old rule; more than one
        // means an un-updated drive could start them either way round.
        settled: orders.length <= 2,
        tied: showOrderTie(rig, fromD, step.d)
    };
}

// Two moving pillars the drive's rule can barely tell apart: their positions
// sit within a millimetre of the same distance from the average, so which of
// them goes first comes off the last bits of a double rather than off
// anything anyone typed. A centimetre either way settles it.
const SHOW_TIE_M = 0.001;
function showOrderTie(rig, fromD, toD) {
    const to = showSavedFromPose(rig, toD);
    // The drives' own mean, added the way they add it (rigSum).
    const mean = rigSum(to) / (to.length || 1);
    const moves = k => Math.abs((toD[k] || 0) - (fromD[k] || 0)) > 0.0001;
    let best = null;
    for (let i = 0; i < to.length; i++) {
        for (let j = i + 1; j < to.length; j++) {
            if (!moves(i) || !moves(j)) continue;
            const gap = Math.abs(Math.abs(to[i] - mean) - Math.abs(to[j] - mean));
            if (gap > SHOW_TIE_M) continue;
            if (!best || gap < best.gap) best = { gap, pair: [i + 1, j + 1] };
        }
    }
    return best ? best.pair : null;
}

// Where a pillar stands along its track, in the units the file holds and the
// drives read: move_order_geometry's home_offset_m plus that slave's
// position. (showAlongTrack above answers a different question - where a
// point on the plan falls along a track, in meters from end a.) The track's + direction is inside it, so adding to a
// position always moves a pillar up this coordinate.
function showOrderAlong(rig, k, d) {
    const p = rigPillars(rig)[k];
    return rigClean(rigSign(rig.tracks[p.track]) * (p.home_s + (d[k] || 0)));
}

// The order the rig works out for itself once the file carries its geometry,
// written here exactly as ethercat_controller.order_along_tracks writes it in
// Python, and tested against it: of two pillars on a track travelling the
// same way, the one in front sets off first; the tracks interleave, because
// they cannot touch each other; a pillar that stays put is named last.
function showOrderAlongTracks(rig, fromD, toD) {
    const pillars = rigPillars(rig);
    const along = k => showOrderAlong(rig, k, fromD);
    const go = k => rigSign(rig.tracks[pillars[k].track]) * ((toD[k] || 0) - (fromD[k] || 0));
    const moves = k => Math.abs(go(k)) > 0.0001;
    const queues = rig.tracks.map((t, ti) => {
        const mine = pillars.map((p, k) => k).filter(k => pillars[k].track === ti && moves(k));
        // Up the track, front first; then down it, front first. Two pillars
        // never share a place, so the second test only settles a rig whose
        // file has them on top of each other.
        const up = mine.filter(k => go(k) > 0).sort((a, b) => (along(b) - along(a)) || (a - b));
        const down = mine.filter(k => go(k) < 0).sort((a, b) => (along(a) - along(b)) || (a - b));
        return up.concat(down);
    });
    const order = [];
    for (let slot = 0; queues.some(q => slot < q.length); slot++) {
        queues.forEach(q => { if (slot < q.length) order.push(q[slot]); });
    }
    pillars.forEach((p, k) => { if (!moves(k)) order.push(k); });
    return order;
}

// An order for step `i` that cannot collide, worked out from the track
// rather than from the numbers in the file.
//
// The drives rank pillars by how far each one's position sits from the
// average of the positions. On a rig that spreads about its centre that IS
// the distance out from the middle, and outermost-first is right. Packed at
// one end it is not a distance on the track at all: a pillar that never moves
// can score the same as the one going furthest, and two pillars either side
// of the average tie. What actually matters is who is in front of whom, so
// that is what this reads.
//
// The rule: two pillars on a track cannot pass each other, so of any two
// travelling the same way, the one in front sets off first. Pillars on
// different tracks cannot touch, so their queues are interleaved, and a
// pillar that stays put is named last, as the drives name theirs.
function showSafeOrder(rig, show, i) {
    const step = (show.steps || [])[i];
    if (!step || showIsTurn(step)) return null;
    const fromD = i > 0 ? showPoseAt(show, i - 1) : showHomePose(rig);
    const toD = step.d;
    const pillars = rigPillars(rig);
    const saveFrom = showSavedFromPose(rig, fromD);
    const saveTo = showSavedFromPose(rig, toD);
    const at = k => showOrderAlong(rig, k, fromD);
    const order = showOrderAlongTracks(rig, fromD, toD);
    const moving = order.filter(k => Math.abs(saveTo[k] - saveFrom[k]) > 0.0001);
    const rows = moving.map((k, place) => {
        const ahead = moving.slice(0, place).filter(j => pillars[j].track === pillars[k].track);
        const front = ahead.length ? ahead[ahead.length - 1] : -1;
        const room = front < 0 ? 0
            : rigClean(Math.abs(at(k) - at(front)) - rig.pillar_width_m);
        return {
            pillar: pillars[k].number,
            from: saveFrom[k],
            to: saveTo[k],
            note: front < 0
                ? 'sets off first: nothing in front of it on ' +
                  (rig.tracks[pillars[k].track] || {}).name
                : `after p${pillars[front].number}, which it follows ` +
                  `${room.toFixed(2)} m behind`
        };
    });
    order.filter(k => moving.indexOf(k) < 0).forEach(k => {
        rows.push({ pillar: pillars[k].number, from: saveFrom[k], to: saveTo[k],
                    note: 'last: it does not move in this step' });
    });
    // Judged by the check that refused the step, not by the rule that built
    // the order: if the two ever disagree, the check is the one to believe.
    const safe = !showMoveCollision(rig, fromD, toD,
                                    { move_order: 'define', move_order_list: order },
                                    showStaggerMs(show), null);
    return { order, rows, safe };
}

// Whether a template's rotation axis is the second motor of each pair. The
// slave lists are what the drives are handed, so they are believed first; a
// file that carries none falls back to the meta flag hmrs_roles.js reads, and
// then to the layout every template had before that flag existed.
function showRotationSecond(cfg) {
    const rot = cfg && cfg.slaves && cfg.slaves.rotation_slaves;
    if (Array.isArray(rot) && rot.length && Number.isInteger(rot[0])) return rot[0] % 2 === 1;
    return hmrsInverseFromMeta(((cfg && cfg.template) || {}).meta || {});
}

// With is_global off, the drives time each step from its own fields. When a
// step differs from the template, a show-wide stagger would change how the
// show runs, so it stays with the classic editor.
function showStepsTimeThemselves(cfg) {
    const tpl = (cfg && cfg.template) || {};
    if (tpl.is_global !== false) return false;
    const together = tpl.is_simultaneous === undefined ? true : !!tpl.is_simultaneous;
    const stagger = Number.isFinite(tpl.slave_delay_ms) ? tpl.slave_delay_ms : 10;
    return (tpl.steps || []).some(s => (
        (s.is_simultaneous !== undefined && !!s.is_simultaneous !== together) ||
        (s.slave_delay_ms !== undefined && s.slave_delay_ms !== stagger)));
}

// Whether saving `cfg` from this editor would change how the drives run it.
// showToTemplate writes one shape: speeds as whole numbers with csp_max_step
// 100 and no csp_velocity, movement slaves 0, 1, 2 ... in pillar order, no
// rotation slaves, home_pos_M all zero, at most one Home step and only first,
// every other step a movement step with a delay, and no loop. A file from the
// builder is already that shape. One edited by hand or in Developer can hold
// something else, and the show model does not keep it: the file goes to the
// classic editor, which does. Each check reads the file the way motor_process
// does (~4950-5200), so a file only goes there when its re-save would differ.
function showSaveWouldChange(cfg) {
    const tpl = (cfg && cfg.template) || {};
    const has = (o, k) => !!o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);
    const whole = v => Number.isInteger(v) && v > 0;
    // speed_config.get('movement_speed', {}): velocity, acceleration and
    // deceleration have no editor default the drives share, so each must be
    // there and whole. CSP reads csp_velocity, then csp_max_step, then 800.
    const sp = (cfg && cfg.speed && cfg.speed.movement_speed) || {};
    if (!whole(sp.velocity) || !whole(sp.acceleration) || !whole(sp.deceleration)) return true;
    // Which kinds of axis the file drives. This editor writes 'both' for a
    // turning rig and 'movement' for the rest, so a file saying anything else
    // would come back saying something different about the rig.
    const mode = tpl.operation_mode === undefined ? 'both' : tpl.operation_mode;
    if (mode !== (showTemplateProduct(cfg) === 'hmrs' ? 'both' : 'movement')) return true;
    const csp = has(sp, 'csp_velocity') ? sp.csp_velocity : (has(sp, 'csp_max_step') ? sp.csp_max_step : 800);
    if (csp !== 100) return true;
    // template.get('loop', False) and template.get('loop_count', 1); the save
    // writes neither.
    if (has(tpl, 'loop') && tpl.loop !== false && tpl.loop !== null && tpl.loop !== 0) return true;
    if (has(tpl, 'loop_count') && tpl.loop_count !== 1) return true;
    // Which motor each position goes to. A slider's movement slaves run
    // 0, 1, 2...; a Move + Rotate rig interleaves the pairs, and which of the
    // two comes first is hmrs_roles.js's answer, not a guess made here.
    const slaves = (cfg && cfg.slaves) || {};
    const ms = slaves.movement_slaves;
    const pillars = showTemplatePillars(cfg);
    const turns = showTemplateProduct(cfg) === 'hmrs';
    if (!Array.isArray(ms)) return true;
    if (pillars && ms.length !== pillars) return true;
    const rs = slaves.rotation_slaves;
    if (turns) {
        const roles = hmrsSlaveRoles(ms.length, showRotationSecond(cfg));
        if (ms.some((s, i) => s !== roles.movementSlaves[i])) return true;
        if (!Array.isArray(rs) || rs.length !== ms.length) return true;
        if (rs.some((s, i) => s !== roles.rotationSlaves[i])) return true;
    } else {
        if (ms.some((s, i) => s !== i)) return true;
        if (Array.isArray(rs) && rs.length) return true;
    }
    // A Home step drives every motor to home_pos_M, whatever else it names.
    const homePos = (cfg && cfg.positions && cfg.positions.home_pos_M);
    if (homePos !== undefined && (!Array.isArray(homePos) || homePos.some(v => v !== 0))) return true;
    const steps = Array.isArray(tpl.steps) ? tpl.steps : [];
    const homes = steps.map((s, i) => ((s || {}).type === 'home' ? i : -1)).filter(i => i >= 0);
    if (homes.length > 1 || (homes.length === 1 && homes[0] !== 0)) return true;
    // step.get('type', 'all'): with no rotation slaves 'all' moves exactly
    // what 'movement' does; anything else does not. step.get('delay', 1.0)
    // is slept as written, so a delay that is there must be a number.
    return steps.some(s => {
        const type = has(s, 'type') ? s.type : 'all';
        const known = type === 'home' || type === 'movement' || type === 'all' ||
                      (turns && type === 'rotation');
        if (!known) return true;
        // A rotation step reads its values from `position`; a file that names
        // them somewhere else would be re-saved pointing at the wrong set.
        if (turns && type === 'rotation' && has(s, 'position_rotation')) return true;
        // A move order is stored in slaves and edited in pillars. On a turning
        // rig an order naming a rotation slave has no pillar to be edited as,
        // so re-saving it would drop that slave from the order.
        if (turns && s.move_order === 'define' && Array.isArray(s.move_order_list) &&
            s.move_order_list.some(k => hmrsPillarOfMovementSlave(k, showRotationSecond(cfg)) < 0)) {
            return true;
        }
        return has(s, 'delay') && !Number.isFinite(s.delay);
    });
}

// Whether `cfg` is a show at all: config.json and brake.json sit in the same
// folder, and a guessed rig would re-save a show over them.
function showIsShow(cfg) {
    const tpl = cfg && cfg.template;
    return !!tpl && typeof tpl === 'object' && !Array.isArray(tpl) && Array.isArray(tpl.steps) &&
        !!cfg.slaves && Number.isInteger(cfg.slaves.count) && cfg.slaves.count > 0;
}

// What opening `cfg` means:
//   throws                      not a show: no template steps, or no slaves
//   {mode: 'classic', why}      a show this editor cannot hold yet; /template
//                               still edits Matrix, a step that moves and
//                               turns at once, steps that time themselves, and
//                               a file this editor would change on saving
//   {mode: 'show', rig, show}   saved here before: posed on its own rig copy
//   {mode: 'guess', rig}        older than this editor: a rig guessed from its
//                               settings, shape-checked before anything is posed
function showOpenPlan(cfg) {
    if (!showIsShow(cfg)) throw new Error('this file holds no show');
    const tpl = (cfg && cfg.template) || {};
    if (showTemplateEditor(cfg) === 'classic') {
        return { mode: 'classic', why: 'This template was saved in the classic editor' };
    }
    const copy = (tpl.meta || {}).rig_copy;
    const copyOk = copy !== undefined && rigShapeProblem(copy) === null;
    const product = copyOk ? copy.product : showTemplateProduct(cfg);
    if (product !== 'hmrs_slider' && product !== 'hmrs') {
        const word = SHOW_CLASSIC_WORDS[product] || (product.startsWith('matrix') ? 'Matrix' : product);
        return { mode: 'classic', why: `${word} shows are still edited in the classic editor` };
    }
    // With rotation axes, a step that moves and turns at once drives both;
    // this editor writes a move or a turn, never both. (Without them, 'all'
    // moves exactly what 'movement' moves, and showSaveWouldChange allows it.)
    if (product === 'hmrs' && (tpl.steps || []).some(s => s && s.type === 'all')) {
        return { mode: 'classic',
                 why: 'This show has a step that moves and turns at once, which only the classic editor writes' };
    }
    if (showStepsTimeThemselves(cfg)) {
        return { mode: 'classic',
                 why: 'This show sets its stagger step by step, which only the classic editor keeps' };
    }
    if (showSaveWouldChange(cfg)) {
        return { mode: 'classic',
                 why: 'This show has settings this editor would change on saving, which only the classic editor keeps' };
    }
    if (copyOk) {
        try {
            return { mode: 'show', rig: copy, show: showFromTemplate(cfg, copy) };
        } catch (e) {
            // A copy that no longer fits the file's own positions: the numbers
            // are what the drives run, so the rig is guessed afresh.
        }
    }
    // Try to derive a guess from the settings
    let guess;
    try {
        guess = rigInferFromTemplate(cfg);
    } catch (e) {
        return { mode: 'classic', why: e.message };
    }
    // Check that the guess is valid
    const problem = rigShapeProblem(guess);
    if (problem) {
        return { mode: 'classic',
                 why: `This show's settings do not describe a rig this editor can draw: ${problem}` };
    }
    return { mode: 'guess', rig: guess };
}

// How many pillars a slider template's positions are for.
function showTemplatePillars(cfg) {
    const tpl = (cfg && cfg.template) || {};
    const positions = (cfg && cfg.positions) || {};
    const step = (tpl.steps || []).find(s => s.type !== 'home' && Array.isArray(positions[s.position]));
    return step ? positions[step.position].length : 0;
}
