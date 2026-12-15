// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// The rig, as numbers. Nothing here touches the page: the designer draws what
// these return, the show editor poses against them, and every rule is tested
// under node. Plan coordinates are meters, x to the right and y up, seen from
// above. A track runs from end a to end b; `s` is meters from a.

const RIG_PRODUCTS = ['hmrs_slider', 'hmrs', 'matrix'];

// cos(180°) is not exactly -1 in floating point. Unrounded, that noise lands
// in a saved file and puts a pillar a hair off its rail. -0 is folded too:
// it compares equal to 0 but prints and serialises oddly.
function rigClean(v) {
    const r = Math.round(v * 1e6) / 1e6;
    return r === 0 ? 0 : r;
}

function rigDefault(name, product) {
    return {
        version: 1,
        name: name || 'New rig',
        product: RIG_PRODUCTS.includes(product) ? product : 'hmrs_slider',
        pillar_width_m: 0.5,
        turn_deg: RIG_TURN_DEFAULT_DEG,
        screen: { width_m: 0.5, height_m: 1.0, bottom_m: 0.4 },
        rotation_first: true,
        tracks: []
    };
}

function rigNewTrack(rig, at) {
    const used = new Set((rig.tracks || []).map(t => t.name));
    let n = 1;
    while (used.has('Track ' + n)) n++;
    return {
        name: 'Track ' + n,
        a: at ? [at[0], at[1]] : [0, 0],
        deg: 0,
        length_m: 2.5,
        zero_m: 0,
        plus: 'toward_b',
        cable_in: 'a',
        pillars: 4,
        home: 'packed',
        front: 'left',
        screens: 'front'
    };
}

function rigTrackDir(track) {
    const r = track.deg * Math.PI / 180;
    return [rigClean(Math.cos(r)), rigClean(Math.sin(r))];
}

function rigPointAt(track, s) {
    const u = rigTrackDir(track);
    return [rigClean(track.a[0] + u[0] * s), rigClean(track.a[1] + u[1] * s)];
}

function rigTrackEnd(track) {
    return rigPointAt(track, track.length_m);
}

// Home centres along the track, from end a to end b.
function rigHomes(rig, track) {
    if (track.home === 'custom' && Array.isArray(track.home_m)) {
        return track.home_m.map(rigClean);
    }
    const n = track.pillars;
    const w = rig.pillar_width_m;
    const z = track.zero_m;
    const out = [];
    for (let j = 0; j < n; j++) {
        if (track.home === 'centred') {
            out.push(z + (j - (n - 1) / 2) * w);
        } else if (track.length_m - z >= z) {
            // Packed from a 0 at (or nearer) end a: the group runs toward b.
            out.push(z + (0.5 + j) * w);
        } else {
            // Packed from a 0 nearer end b: the group runs back toward a.
            out.push(z - (n - j - 0.5) * w);
        }
    }
    return out.map(rigClean);
}

// The cable enters at one end and meets the pillars in order from there.
function rigSlotOfCable(track, c) {
    return track.cable_in === 'a' ? c : track.pillars - 1 - c;
}

// Every pillar in cable order - which is the order the numbers run and the
// order the slaves run, one loop through every track.
function rigPillars(rig) {
    const out = [];
    let number = 1;
    rig.tracks.forEach((track, ti) => {
        const homes = rigHomes(rig, track);
        for (let c = 0; c < track.pillars; c++) {
            const slot = rigSlotOfCable(track, c);
            out.push({
                number: number++,
                track: ti,
                slot,
                home_s: homes[slot],
                xy: rigPointAt(track, homes[slot])
            });
        }
    });
    return out;
}

// The slave lists a saved template carries. HMRS pairing is decided in
// hmrs_roles.js and nowhere else - it was once written out by hand in ten
// places.
function rigSlaves(rig) {
    const pillars = rigPillars(rig);
    const n = pillars.length;
    if (rig.product === 'hmrs') {
        const roles = hmrsSlaveRoles(n, !rig.rotation_first);
        return {
            count: n * 2,
            names: roles.names,
            movement_slaves: roles.movementSlaves,
            rotation_slaves: roles.rotationSlaves
        };
    }
    if (rig.product === 'hmrs_slider') {
        return {
            count: n,
            names: pillars.map(p => 'Movement ' + p.number),
            movement_slaves: pillars.map(p => p.number - 1)
        };
    }
    // Matrix numbers screens rather than pillars and arrives with vertical
    // tracks in Phase 5. Refusing beats numbering it wrongly.
    throw new Error('Matrix rigs are not supported yet');
}

// d is a displacement along a->b. The motor only knows its own sign, which is
// whichever way the track's + arrow points.
function rigSign(track) {
    return track.plus === 'toward_b' ? 1 : -1;
}

function rigSavedFromD(track, d) {
    return rigClean(rigSign(track) * d);
}

function rigDFromSaved(track, saved) {
    return rigClean(rigSign(track) * saved);
}

// Marks for how far a track's pillars can move: lo..hi is the displacement
// they have (m along a->b), and the marks start at the parked group's edges -
// edgeA for moves toward a, edgeB toward b - so the outermost pillar's leading
// edge lines up with the number it would be typed as. One mark every 0.1 m and
// one at each limit, each with the value the file holds; every 0.5 m and each
// limit are labelled in that value's sign. A half-meter label that would
// crowd its limit's label is left off.
function rigScaleTicks(track, lo, hi, edgeA, edgeB) {
    const STEP = 0.1;
    const NEAR = 0.15;
    const out = [];
    const side = (limit, anchor, dir) => {
        const room = rigClean(Math.abs(limit));
        if (!(room > 0)) return;
        const marks = new Map();
        for (let k = 0; k <= Math.floor(rigClean(room / STEP)); k++) {
            marks.set(rigClean(k * STEP), k !== 0 && k % 5 === 0);
        }
        marks.set(room, true);
        marks.forEach((labelled, m) => {
            if (labelled && m !== room && room - m < NEAR) marks.set(m, false);
        });
        marks.forEach((labelled, m) => {
            const d = rigClean(dir * m);
            const saved = rigSavedFromD(track, d);
            out.push({
                s: rigClean(anchor + d),
                saved,
                label: labelled ? (saved > 0 ? '+' : '') + saved.toFixed(2) : ''
            });
        });
    };
    side(lo, edgeA, -1);
    side(hi, edgeB, 1);
    return out.sort((x, y) => x.s - y.s);
}

// Where a track's parked pillars end on each side, in m from end a, or null
// when it has none.
function rigGroupEdges(rig, track) {
    const homes = rigHomes(rig, track);
    if (!homes.length) return null;
    const half = rig.pillar_width_m / 2;
    return { a: rigClean(Math.min(...homes) - half), b: rigClean(Math.max(...homes) + half) };
}

// The unit vector off a track's back side: away from its screens.
function rigBackSide(track) {
    const u = rigTrackDir(track);
    const left = [-u[1], u[0]];
    return track.front === 'left' ? [-left[0], -left[1]] : left;
}

// A point `out` meters off a track's front side, at `s` along it. The Show
// tab draws a turn handle there and may not work it out itself.
function rigFrontPoint(track, s, out) {
    const back = rigBackSide(track);
    const at = rigPointAt(track, s);
    return [rigClean(at[0] - back[0] * out), rigClean(at[1] - back[1] * out)];
}

// ===== checks and handling =====

// How far the rotation axis travels for a given turn of a pillar. The classic
// builder's rule (template_builder.js tplRotationDegToMeters): 0.015 m of belt
// is 45 degrees. The file holds meters, because that is what the drives are
// sent; every screen in this editor says degrees, because that is what the
// person setting it up is looking at.
const RIG_TURN_M_PER_45 = 0.015;
const RIG_TURN_DEFAULT_DEG = 45;

function rigTurnMeters(deg) {
    return rigClean((Number(deg) || 0) * RIG_TURN_M_PER_45 / 45);
}

function rigTurnDeg(meters) {
    return rigClean((Number(meters) || 0) * 45 / RIG_TURN_M_PER_45);
}

// How far a pillar on this rig may turn each way. A rig that says nothing
// turns what the builder always assumed.
function rigTurnLimitDeg(rig) {
    const deg = rig && rig.turn_deg;
    return typeof deg === 'number' && Number.isFinite(deg) && deg > 0 ? deg : RIG_TURN_DEFAULT_DEG;
}

function rigSnap(v, step) {
    return rigClean(Math.round(v / step) * step);
}

// How far the parked group can move each way before a pillar meets an end.
function rigTravel(rig, track) {
    const homes = rigHomes(rig, track);
    const w = rig.pillar_width_m;
    if (!homes.length) return { toward_a: 0, toward_b: 0 };
    return {
        toward_a: rigClean(Math.max(0, Math.min(...homes) - w / 2)),
        toward_b: rigClean(Math.max(0, track.length_m - (Math.max(...homes) + w / 2)))
    };
}

function rigTrackProblems(rig, track) {
    const w = rig.pillar_width_m;
    const need = track.pillars * w;
    if (need > track.length_m + 1e-9) {
        // Home spots cannot fit either; one message says it.
        return [`${track.pillars} pillars need ${need.toFixed(2)} m; ` +
                `${track.name} is ${track.length_m.toFixed(2)} m`];
    }
    if (track.home === 'custom' &&
        !(Array.isArray(track.home_m) && track.home_m.length === track.pillars)) {
        // rigHomes reads home_m as given; a spot missing or spare draws at
        // NaN and passes every check below, so it is named before them.
        return [`${track.name}: needs one home spot per pillar`];
    }
    const out = [];
    const homes = rigHomes(rig, track);
    if (homes.some(s => s - w / 2 < -1e-9 || s + w / 2 > track.length_m + 1e-9)) {
        out.push(`${track.name}: home spots run off the track`);
    }
    // home_m runs from end a to end b, and its index is the slot the cable
    // counts. Out of order is a wrong rig, not a list to sort: sorting would
    // quietly give a pillar another pillar's number.
    const ascending = homes.every((s, j) => j === 0 || s >= homes[j - 1]);
    if (!ascending) {
        out.push(`${track.name}: home spots must run from end A to end B`);
    } else {
        for (let j = 1; j < homes.length; j++) {
            if (homes[j] - homes[j - 1] < w - 1e-9) {
                out.push(`${track.name}: home spots overlap`);
                break;
            }
        }
    }
    return out;
}

// Empty means the rig can be saved. Worded for the person drawing it.
function rigProblems(rig) {
    const out = [];
    if (!String(rig.name || '').trim()) out.push('Give the rig a name');
    if (rig.product === 'matrix') out.push('Matrix rigs are not supported yet');
    if (!rig.tracks.length) out.push('Add a track to start');
    // Every track divides by pillar_width_m and compares against it; a track
    // problem reported against a width of 0 would be noise, not a fact.
    const pillarWidthOk = rig.pillar_width_m > 0;
    if (!pillarWidthOk) out.push('Pillar width must be above 0');
    const seen = new Set();
    rig.tracks.forEach(t => {
        if (seen.has(t.name)) out.push(`Two tracks are called ${t.name}`);
        seen.add(t.name);
        if (pillarWidthOk) out.push(...rigTrackProblems(rig, t));
    });
    return out;
}

// Handling returns copies: the page keeps the rig it started a drag from, so
// every move is computed from the same starting point rather than drifting.
function rigPlaceTrack(track, x, y) {
    return Object.assign({}, track, { a: [rigSnap(x, 0.1), rigSnap(y, 0.1)] });
}

function rigTurnTrack(track, x, y, free) {
    const dx = x - track.a[0];
    const dy = y - track.a[1];
    let deg = Math.atan2(dy, dx) * 180 / Math.PI;
    deg = free ? Math.round(deg) : Math.round(deg / 15) * 15;
    deg = ((deg % 360) + 360) % 360;
    const length = Math.max(0.5, rigSnap(Math.hypot(dx, dy), 0.1));
    // A 0 mark parked at b belongs to that end, not to a distance from a.
    const zeroAtB = track.zero_m > 0 && track.zero_m >= track.length_m - 1e-9;
    return Object.assign({}, track, {
        deg,
        length_m: length,
        zero_m: zeroAtB ? length : Math.min(track.zero_m, length)
    });
}

function rigTurn90(track) {
    return Object.assign({}, track, { deg: (track.deg + 90) % 360 });
}

function rigBounds(rig) {
    const pts = [];
    rig.tracks.forEach(t => { pts.push(t.a, rigTrackEnd(t)); });
    if (!pts.length) return { minX: -2, minY: -2, maxX: 2, maxY: 2 };
    const m = 0.8;
    const xs = pts.map(p => p[0]);
    const ys = pts.map(p => p[1]);
    return {
        minX: rigClean(Math.min(...xs) - m), minY: rigClean(Math.min(...ys) - m),
        maxX: rigClean(Math.max(...xs) + m), maxY: rigClean(Math.max(...ys) + m)
    };
}

// ===== a rig from elsewhere =====

// The shape a reader needs, as rig_files.validate_rig checks it on the
// server. A rig also reaches this page inside a template's meta, which
// nothing on the server looked at - so a copy is checked here before anything
// draws it. A parity test holds the two checks together.
function rigShapeProblem(rig) {
    const num = v => typeof v === 'number' && Number.isFinite(v);
    if (!rig || typeof rig !== 'object' || Array.isArray(rig)) return 'rig must be an object';
    if (rig.version !== 1) return 'version must be 1';
    if (typeof rig.name !== 'string' || !rig.name.trim()) return 'name is required';
    if (!RIG_PRODUCTS.includes(rig.product)) return 'product must be one of ' + RIG_PRODUCTS.join(', ');
    if (!num(rig.pillar_width_m) || rig.pillar_width_m <= 0) return 'pillar_width_m must be a number above 0';
    const screen = rig.screen;
    if (screen !== undefined && screen !== null) {
        if (typeof screen !== 'object' || Array.isArray(screen)) return 'screen must be an object';
        for (const key of ['width_m', 'height_m']) {
            if (key in screen && !(num(screen[key]) && screen[key] > 0)) {
                return `screen.${key} must be a number above 0`;
            }
        }
        if ('bottom_m' in screen && !(num(screen.bottom_m) && screen.bottom_m >= 0)) {
            return 'screen.bottom_m must be a number of at least 0';
        }
    }
    if (rig.turn_deg !== undefined && rig.turn_deg !== null &&
        !(num(rig.turn_deg) && rig.turn_deg > 0 && rig.turn_deg <= 360)) {
        return 'turn_deg must be a number above 0 and at most 360';
    }
    // rigSlaves reads a missing flag as movement-first, which pairs every
    // screen with the wrong motor.
    if (rig.product === 'hmrs' && typeof rig.rotation_first !== 'boolean') {
        return 'rotation_first must be true or false on a Move + Rotate rig';
    }
    if (!Array.isArray(rig.tracks) || !rig.tracks.length) return 'tracks must be a non-empty list';
    for (let i = 0; i < rig.tracks.length; i++) {
        const problem = rigTrackShapeProblem(rig.tracks[i]);
        if (problem) return `track ${i + 1}: ${problem}`;
    }
    if (rig.slices !== undefined && rig.slices !== null) {
        const problem = rigSlicesProblem(rig.slices);
        if (problem) return problem;
    }
    if (rig.audience !== undefined && rig.audience !== null) {
        const problem = rigAudienceProblem(rig.audience);
        if (problem) return problem;
    }
    return null;
}

function rigTrackShapeProblem(t) {
    const num = v => typeof v === 'number' && Number.isFinite(v);
    if (!t || typeof t !== 'object' || Array.isArray(t)) return 'must be an object';
    if (!(Array.isArray(t.a) && t.a.length === 2 && t.a.every(num))) return 'a must be [x, y]';
    for (const key of ['deg', 'zero_m']) {
        if (!num(t[key])) return `${key} must be a number`;
    }
    if (!num(t.length_m) || t.length_m <= 0) return 'length_m must be a number above 0';
    if (!(t.zero_m >= 0 && t.zero_m <= t.length_m)) return 'zero_m must lie on the track';
    if (t.plus !== 'toward_a' && t.plus !== 'toward_b') return 'plus must be toward_a or toward_b';
    if (t.cable_in !== 'a' && t.cable_in !== 'b') return 'cable_in must be a or b';
    if (!Number.isInteger(t.pillars) || t.pillars < 1) return 'pillars must be a whole number of at least 1';
    if (!['packed', 'centred', 'custom'].includes(t.home)) return 'home must be packed, centred or custom';
    if (t.home === 'custom' &&
        !(Array.isArray(t.home_m) && t.home_m.length === t.pillars && t.home_m.every(num))) {
        return 'home_m must list one spot per pillar';
    }
    if (t.front !== 'left' && t.front !== 'right') return 'front must be left or right';
    if (!['front', 'back', 'both'].includes(t.screens)) return 'screens must be front, back or both';
    return null;
}

// slices and audience are the simulator's, and optional. Checked here as
// rig_files.py checks them, message for message.
function rigSlicesProblem(s) {
    const num = v => typeof v === 'number' && Number.isFinite(v);
    if (!s || typeof s !== 'object' || Array.isArray(s)) return 'slices must be an object';
    const frame = s.frame;
    if (!(frame && typeof frame === 'object' && !Array.isArray(frame) &&
          ['w', 'h'].every(k => num(frame[k]) && frame[k] > 0))) {
        return 'slices.frame must have w and h above 0';
    }
    const rects = 'rects' in s ? s.rects : {};
    if (!rects || typeof rects !== 'object' || Array.isArray(rects)) return 'slices.rects must be an object';
    for (const key of Object.keys(rects)) {
        if (!/^[1-9][0-9]*[fb]$/.test(key)) return 'slices.rects keys must name a screen, like 1f or 3b';
        const r = rects[key];
        if (!(Array.isArray(r) && r.length === 4 && r.every(num) && r[2] > 0 && r[3] > 0)) {
            return `slices.rects.${key} must be [x, y, w, h] with w and h above 0`;
        }
    }
    return null;
}

function rigAudienceProblem(a) {
    const num = v => typeof v === 'number' && Number.isFinite(v);
    const pair = v => Array.isArray(v) && v.length === 2 && v.every(num);
    if (!a || typeof a !== 'object' || Array.isArray(a)) return 'audience must be an object';
    if (!pair(a.eye)) return 'audience.eye must be [x, y]';
    if (!pair(a.look)) return 'audience.look must be [x, y]';
    if (!(num(a.height_m) && a.height_m >= 0)) return 'audience.height_m must be a number of at least 0';
    return null;
}

// Two rigs are one rig when every field matches, whatever order a file
// wrote its keys in.
function rigCanonical(v) {
    if (Array.isArray(v)) return '[' + v.map(rigCanonical).join(',') + ']';
    if (v && typeof v === 'object') {
        return '{' + Object.keys(v).sort()
            .map(k => JSON.stringify(k) + ':' + rigCanonical(v[k])).join(',') + '}';
    }
    return JSON.stringify(v);
}

function rigSame(a, b) {
    return rigCanonical(a) === rigCanonical(b);
}

// Where a show's copy of its rig stands against the rig file of that name on
// this PC: the same rig, one that has moved on since, or none at all.
function rigFileStatus(copy, fileRig) {
    if (!fileRig) return 'missing';
    return rigSame(copy, fileRig) ? 'saved' : 'changed';
}

// An end of a track in the words the plan is drawn in - how it lies on the
// screen, not the letter the file gives it.
function rigEndWord(track, end) {
    const u = rigTrackDir(track);
    const v = end === 'b' ? u : [-u[0], -u[1]];
    if (Math.abs(v[0]) >= Math.abs(v[1])) return v[0] > 0 ? 'right' : 'left';
    return v[1] > 0 ? 'top' : 'bottom';
}

// What the author checks against the real rig before a guessed rig is
// trusted: which way + moves each track, and where its first pillar is.
function rigGuessFacts(rig) {
    let first = 1;
    return rig.tracks.map(t => {
        const plus = rigEndWord(t, t.plus === 'toward_b' ? 'b' : 'a');
        const cable = rigEndWord(t, t.cable_in);
        const fact = `${t.name}: + moves pillars toward the ${plus} end, ` +
                     `and pillar ${first} is at the ${cable} end`;
        first += t.pillars;
        return fact;
    });
}
