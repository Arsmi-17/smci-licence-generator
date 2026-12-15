// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// The .show.json document: a rig, a video, and a list of moments on the
// video's clock. The score is the source of truth; the template the drives
// run is compiled from it and is a build output.
//
// Nothing here knows about the rig's geometry. A pose is carried, not
// resolved - shapes.js does that - so this file stays readable and a score
// can be read on a machine that has never seen the rig.

'use strict';

const SCORE_VERSION = 1;
const SCORE_KIND = 'smci.show';

function scoreId() {
    return 'm' + Math.random().toString(36).slice(2, 9);
}

function scoreNew(name, rig, video) {
    return {
        version: SCORE_VERSION,
        kind: SCORE_KIND,
        name: name || '',
        rig: rig || {},
        video: video || {},
        calibration: null,
        render: { mode: 'sliced' },
        moments: [{
            id: scoreId(),
            at_s: 0,
            pose: { kind: 'shape', shape: 'together', amount: 0 }
        }]
    };
}

// One entry: seconds, mm:ss, or hh:mm:ss, with an optional decimal.
function scoreParseOne(raw) {
    const text = String(raw).trim().replace(/s$/i, '');
    if (!/^\d+(?::[0-5]?\d){0,2}(?:\.\d+)?$/.test(text)) return NaN;
    return text.split(':').map(Number)
        .reduce((seconds, part) => seconds * 60 + part, 0);
}

// What the creative team sent, in whatever shape they wrote it. Sorted,
// de-duplicated, and refused by name rather than silently dropped - a time
// quietly ignored is a moment missing from the show.
function scoreParseTimes(text, duration) {
    const entries = String(text || '')
        .split(/[\r\n,;]+/).map((part) => part.trim()).filter(Boolean);
    if (!entries.length) return { times: [], error: '' };
    const seen = [];
    for (const entry of entries) {
        const seconds = scoreParseOne(entry);
        if (!Number.isFinite(seconds)) {
            return { times: [],
                     error: '"' + entry + '" is not a time. Use seconds, mm:ss or hh:mm:ss.' };
        }
        if (duration > 0 && seconds > duration + 0.001) {
            return { times: [],
                     error: '"' + entry + '" is past the end of the video.' };
        }
        const rounded = Math.round(seconds * 1000) / 1000;
        if (!seen.some((v) => Math.abs(v - rounded) < 0.0005)) seen.push(rounded);
    }
    seen.sort((a, b) => a - b);
    return { times: seen, error: '' };
}

// Re-pasting a list must not throw away the shapes already chosen, so a
// moment whose time is unchanged keeps its pose and its id.
function scoreMomentsFromTimes(score, times) {
    const existing = score.moments || [];
    const moments = times.map((at) => {
        const match = existing.find((m) => Math.abs(m.at_s - at) < 0.0005);
        if (match) return Object.assign({}, match, { at_s: at });
        return {
            id: scoreId(),
            at_s: at,
            pose: { kind: 'shape', shape: 'together', amount: 0 }
        };
    });
    return Object.assign({}, score, { moments: moments });
}

function scoreGaps(score) {
    const moments = score.moments || [];
    const out = [];
    for (let i = 1; i < moments.length; i++) {
        out.push({
            from: moments[i - 1].id,
            to: moments[i].id,
            seconds: Math.round((moments[i].at_s - moments[i - 1].at_s) * 1000) / 1000
        });
    }
    return out;
}

function scoreMomentPose(score, id, pose) {
    const moments = (score.moments || []).map((m) =>
        (m.id === id ? Object.assign({}, m, { pose: pose }) : m));
    return Object.assign({}, score, { moments: moments });
}

// A file somebody handed us. Refused clearly, never half-loaded: a partly
// read score is an editor showing one show and saving another.
function scoreRead(text) {
    let raw;
    try {
        raw = JSON.parse(text);
    } catch (e) {
        return { score: null, error: 'That file is not readable JSON.' };
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return { score: null, error: 'That file is not a show.' };
    }
    if (raw.kind !== SCORE_KIND) {
        return { score: null,
                 error: 'That file is not a show. A show file says kind "' + SCORE_KIND + '".' };
    }
    const version = Number(raw.version);
    if (!Number.isFinite(version) || version < 1) {
        return { score: null, error: 'That show file has no usable version.' };
    }
    if (version > SCORE_VERSION) {
        return { score: null,
                 error: 'That show was written by a newer version (' + version +
                        '). This app reads up to ' + SCORE_VERSION + '.' };
    }
    if (!Array.isArray(raw.moments) || !raw.moments.length) {
        return { score: null, error: 'That show has no moments in it.' };
    }
    for (const moment of raw.moments) {
        if (!moment || typeof moment !== 'object' ||
            !Number.isFinite(Number(moment.at_s)) || Number(moment.at_s) < 0) {
            return { score: null, error: 'That show has a moment with no usable time.' };
        }
        if (!moment.pose || typeof moment.pose !== 'object') {
            return { score: null, error: 'That show has a moment with no pose.' };
        }
    }
    const moments = raw.moments
        .map((m) => Object.assign({}, m, {
            id: m.id || scoreId(), at_s: Number(m.at_s)
        }))
        .sort((a, b) => a.at_s - b.at_s);
    return {
        score: {
            version: SCORE_VERSION,
            kind: SCORE_KIND,
            name: String(raw.name || ''),
            rig: raw.rig || {},
            video: raw.video || {},
            calibration: raw.calibration || null,
            render: raw.render || { mode: 'sliced' },
            moments: moments
        },
        error: ''
    };
}

function scoreWrite(score) {
    return JSON.stringify(score, null, 2);
}
