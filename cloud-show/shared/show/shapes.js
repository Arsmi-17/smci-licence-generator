// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// A named shape becomes a pose.
//
// `amount` is 0..1 of the LEGAL range, not of the track: the largest
// displacement at which the validator still accepts the pose is found by
// bisection, and `amount` scales that. So the slider cannot hand a user a
// pose the rig cannot strike, and the only way to create a geometry problem
// is to drag a pillar on purpose. Everything else in the designer leans on
// that, so do not weaken it.
//
// Two things that are easy to get wrong:
//
//   - rigPillars() is in CABLE order, numbered across tracks. A shape runs
//     along the track, so a track's pillars are sorted by home_s, the offsets
//     applied in that order, and written back by cable index.
//   - pillars on different tracks cannot collide, so each track's range is
//     solved on its own. Otherwise one cramped track pins every other.

'use strict';

const SHAPE_BISECTIONS = 24;

function shapeCatalogue() {
    return [
        { id: 'together',   label: 'Together',        hint: 'packed at home' },
        { id: 'spread',     label: 'Spread evenly',   hint: 'equal gaps along the track' },
        { id: 'from_centre',label: 'Open from centre',hint: 'the outer pair steps out' },
        { id: 'split',      label: 'Split in two',    hint: 'two groups part' },
        { id: 'fan',        label: 'Fan one way',     hint: 'each a little further' }
    ];
}

// Dimensionless offsets along the track, largest absolute value 1 so that
// `metres` below is exactly how far the furthest pillar travels.
function shapeUnits(id, count) {
    const n = Math.max(0, count | 0);
    if (!n) return [];
    if (n === 1 || id === 'together') return new Array(n).fill(0);
    const out = new Array(n).fill(0);
    if (id === 'spread') {
        const half = (n - 1) / 2;
        for (let i = 0; i < n; i++) out[i] = (i - half) / half;
    } else if (id === 'from_centre') {
        out[0] = -1;
        out[n - 1] = 1;
    } else if (id === 'split') {
        for (let i = 0; i < n; i++) out[i] = i < n / 2 ? -1 : 1;
    } else if (id === 'fan') {
        for (let i = 0; i < n; i++) out[i] = i / (n - 1);
    }
    return out;
}

// A track's pillars, in order along the track, carrying their cable index so
// a displacement can be written back where the pose array expects it.
function shapeTrackPillars(rig, trackIndex) {
    return rigPillars(rig)
        .map((p, index) => ({ index: index, home_s: p.home_s, track: p.track,
                              number: p.number }))
        .filter((p) => p.track === trackIndex)
        .sort((a, b) => a.home_s - b.home_s);
}

// One track's new positions, in along-track order.
//
// A rig homes its pillars packed against one end, so there is no room on the
// inside: a spread measured symmetrically about home would be illegal at
// every amount, and the slider would do nothing at all. The shape's spacing
// is what the user asked for, not where its middle sits, so the whole group
// slides by one common offset until it is back inside the track. Spacing,
// order and symmetry between pillars all survive that; only the group's
// centre moves, and at amount 0 the offset is 0, so home is still home.
// A pose is displacement from home - showHomePose is all zeros - so the
// shift is worked out in absolute along-track metres and handed back as a
// displacement again.
function shapeTrackPositions(rig, id, trackIndex, metres) {
    const track = rig.tracks[trackIndex];
    const pillars = shapeTrackPillars(rig, trackIndex);
    if (!pillars.length) return [];
    const units = shapeUnits(id, pillars.length);
    const absolute = pillars.map((p, i) => p.home_s + units[i] * metres);
    const edge = rig.pillar_width_m / 2;
    const low = Math.min.apply(null, absolute);
    const high = Math.max.apply(null, absolute);
    // The bounds never ask the group to sit further inside the track than
    // home already does. A rig may home its pillars so a footprint overhangs
    // slightly - showTrackLimits allows exactly that - and measuring against
    // the bare track ends made the shift fire at amount 0, so the opening
    // moment compiled a few centimetres of movement that should not exist.
    const homes = pillars.map((p) => p.home_s);
    const lowBound = Math.min(edge, Math.min.apply(null, homes));
    const highBound = Math.max(track.length_m - edge, Math.max.apply(null, homes));
    // Both ways: a rig may home its pillars against either end, so the group
    // slides up the track or back down it, whichever it has run off. If it
    // has run off both ends the shape simply does not fit and the bisection
    // in shapeMaxMetres rejects this much travel.
    let shift = 0;
    if (low < lowBound) shift = lowBound - low;
    else if (high > highBound) shift = highBound - high;
    return pillars.map((p, i) => rigClean(units[i] * metres + shift));
}

// The pose with one track displaced by `metres` and every other at home.
function shapeOneTrack(rig, id, trackIndex, metres) {
    const home = showHomePose(rig);
    const d = home.slice();
    const pillars = shapeTrackPillars(rig, trackIndex);
    const positions = shapeTrackPositions(rig, id, trackIndex, metres);
    pillars.forEach((p, i) => { d[p.index] = positions[i]; });
    return d;
}

// How far this shape can go on this track before the validator objects.
function shapeMaxMetres(rig, id, trackIndex) {
    const track = rig.tracks[trackIndex];
    if (!track) return 0;
    const travel = rigTravel(rig, track);
    const ceiling = Math.max(travel.toward_a, travel.toward_b);
    if (!(ceiling > 0)) return 0;
    const legal = (metres) =>
        showPoseProblems(rig, shapeOneTrack(rig, id, trackIndex, metres)).length === 0;
    if (legal(ceiling)) return rigClean(ceiling);
    let lo = 0;
    let hi = ceiling;
    for (let i = 0; i < SHAPE_BISECTIONS; i++) {
        const mid = (lo + hi) / 2;
        if (legal(mid)) lo = mid;
        else hi = mid;
    }
    return rigClean(lo);
}

// A nudge is applied raw, on purpose: dragging a pillar somewhere the rig
// cannot go must produce a problem the score reports in words, not a value
// silently moved back under the user's hand.
function shapePose(rig, id, amount, nudge) {
    const home = showHomePose(rig);
    const d = home.slice();
    rig.tracks.forEach((track, ti) => {
        const metres = Math.max(0, Math.min(1, Number(amount) || 0)) *
            shapeMaxMetres(rig, id, ti);
        const pillars = shapeTrackPillars(rig, ti);
        const positions = shapeTrackPositions(rig, id, ti, metres);
        pillars.forEach((p, i) => { d[p.index] = positions[i]; });
    });
    const moved = nudge || {};
    rigPillars(rig).forEach((p, index) => {
        const by = Number(moved[String(p.number)]);
        if (Number.isFinite(by) && by !== 0) d[index] = rigClean(d[index] + by);
    });
    return d;
}
