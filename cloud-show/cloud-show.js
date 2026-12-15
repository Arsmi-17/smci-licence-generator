// The cloud show designer's own state. Not shared with SMCI: pages share no
// UI JS here, only the model files under shared/.
//
// Browser storage is the only place a cloud show lives, and it is hostile. It
// can be missing, blocked by a privacy setting, full, or holding junk written
// under the same key by something else. Every read is wrapped and every
// failure degrades to an empty list, because the alternative is a blank page
// and somebody's afternoon gone.

'use strict';

const CLOUD_STORE_KEY = 'smci.cloud-show.v1';
const CLOUD_SCREENS = ['start', 'video', 'moments', 'shape', 'simulate', 'score'];

const cloud = {
    score: null,       // the show being edited
    id: null,          // its id in storage, null until first saved
    rig: null,         // the chosen rig
    rigs: [],          // starter rigs plus anything imported
    calibration: null,
    verified: false,
    moment: null,      // which moment the shape screen is on
    storageOk: true
};

// ===== storage =====

function cloudStorage() {
    try {
        const store = globalThis.localStorage;
        if (!store || typeof store.getItem !== 'function') return null;
        return store;
    } catch (e) {
        return null;
    }
}

function cloudStoreRows() {
    const store = cloudStorage();
    if (!store) return [];
    let raw;
    try {
        raw = store.getItem(CLOUD_STORE_KEY);
    } catch (e) {
        return [];
    }
    if (!raw) return [];
    let parsed;
    try {
        parsed = JSON.parse(raw);
    } catch (e) {
        return [];
    }
    if (!Array.isArray(parsed)) return [];
    // One bad row must not hide the good ones: somebody else's junk, or a
    // half-written save, should cost that show and nothing more.
    return parsed.filter((row) => row && typeof row === 'object' &&
        typeof row.id === 'string' && row.score && typeof row.score === 'object');
}

function cloudStoreList() {
    // Newest first, and a tie goes to whichever was written later: two saves
    // inside the same millisecond carry the same timestamp, and "newest" must
    // still mean something then.
    return cloudStoreRows()
        .map((row, index) => ({ row: row, index: index }))
        .sort((a, b) => {
            const when = String(b.row.saved_at || '')
                .localeCompare(String(a.row.saved_at || ''));
            return when !== 0 ? when : b.index - a.index;
        })
        .map((entry) => entry.row);
}

function cloudStoreWrite(rows) {
    const store = cloudStorage();
    if (!store) return false;
    try {
        store.setItem(CLOUD_STORE_KEY, JSON.stringify(rows));
        return true;
    } catch (e) {
        return false;
    }
}

function cloudStoreId() {
    return 's' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

function cloudStoreSave(score, id) {
    const rows = cloudStoreRows();
    const key = id || cloudStoreId();
    const row = {
        id: key,
        name: score.name || 'Untitled show',
        saved_at: new Date().toISOString(),
        score: JSON.parse(JSON.stringify(score))
    };
    const at = rows.findIndex((r) => r.id === key);
    if (at >= 0) rows[at] = row;
    else rows.push(row);
    return cloudStoreWrite(rows) ? key : null;
}

function cloudStoreDelete(id) {
    const rows = cloudStoreRows().filter((r) => r.id !== id);
    return cloudStoreWrite(rows);
}

// ===== screens =====

function cloudScreen(name) {
    if (CLOUD_SCREENS.indexOf(name) < 0) return null;
    const target = 'screen-' + name;
    document.querySelectorAll('.screen').forEach((section) => {
        section.hidden = section.id !== target;
    });
    return name;
}

// ===== import =====

function cloudImport(text) {
    return scoreRead(text);
}

function cloudReadRig(text) {
    let raw;
    try {
        raw = JSON.parse(text);
    } catch (e) {
        return { rig: null, error: 'That file is not readable JSON.' };
    }
    if (!raw || typeof raw !== 'object' || !Array.isArray(raw.tracks)) {
        return { rig: null, error: 'That file is not a rig - a rig has tracks in it.' };
    }
    if (raw.product !== 'hmrs_slider' && raw.product !== 'hmrs') {
        return { rig: null,
                 error: 'This designer handles HMRS Slider and HMRS Move + Rotate rigs. ' +
                        'That one is "' + String(raw.product) + '".' };
    }
    const problems = rigProblems(raw);
    if (problems.length) return { rig: null, error: problems[0] };
    return { rig: raw, error: '' };
}

// ===== rendering the start screen =====

function cloudRigSummary(rig) {
    const pillars = rigPillars(rig).length;
    return pillars + (pillars === 1 ? ' pillar' : ' pillars') + ' on ' +
        rig.tracks.length + (rig.tracks.length === 1 ? ' track' : ' tracks');
}

function cloudRigPlan(rig) {
    // A plan view at a glance. Scaled to fit whatever the rig's extents are,
    // so a 2.5 m corner and a 5 m straight both read.
    const pts = [];
    rig.tracks.forEach((track) => {
        pts.push(rigPointAt(track, 0), rigPointAt(track, track.length_m));
    });
    const xs = pts.map((p) => p[0]);
    const ys = pts.map((p) => p[1]);
    const pad = 0.6;
    const minX = Math.min.apply(null, xs) - pad;
    const minY = Math.min.apply(null, ys) - pad;
    const w = Math.max(0.1, Math.max.apply(null, xs) + pad - minX);
    const h = Math.max(0.1, Math.max.apply(null, ys) + pad - minY);
    const rails = rig.tracks.map((track) => {
        const a = rigPointAt(track, 0);
        const b = rigPointAt(track, track.length_m);
        return '<line x1="' + (a[0] - minX) + '" y1="' + (a[1] - minY) +
            '" x2="' + (b[0] - minX) + '" y2="' + (b[1] - minY) +
            '" stroke="#9aa4c2" stroke-width="0.08" stroke-linecap="round"/>';
    }).join('');
    const feet = rigPillars(rig).map((p) => {
        const half = rig.pillar_width_m / 2;
        return '<circle cx="' + (p.xy[0] - minX) + '" cy="' + (p.xy[1] - minY) +
            '" r="' + half * 0.8 + '" fill="#2f63d8"/>';
    }).join('');
    return '<svg viewBox="0 0 ' + w + ' ' + h + '" role="img" aria-label="Plan view of ' +
        rig.name + '">' + rails + feet + '</svg>';
}

function cloudRenderRigs() {
    const grid = document.getElementById('rigGrid');
    grid.innerHTML = '';
    cloud.rigs.forEach((rig, index) => {
        const card = document.createElement('button');
        card.type = 'button';
        card.className = 'rig-card';
        card.setAttribute('aria-pressed', String(cloud.rig === rig));
        card.innerHTML = cloudRigPlan(rig) +
            '<b></b><span></span>';
        card.querySelector('b').textContent = rig.name;
        card.querySelector('span').textContent = cloudRigSummary(rig);
        card.addEventListener('click', () => {
            cloud.rig = rig;
            cloudRenderRigs();
        });
        grid.appendChild(card);
    });
}

function cloudWhen(iso) {
    const when = new Date(iso);
    return isNaN(when.getTime()) ? '' : when.toLocaleString();
}

function cloudRenderShows() {
    const list = document.getElementById('showList');
    const rows = cloudStoreList();
    list.innerHTML = '';
    document.getElementById('showCount').textContent =
        rows.length + (rows.length === 1 ? ' saved' : ' saved');
    if (!rows.length) {
        const empty = document.createElement('div');
        empty.className = 'control-label';
        empty.textContent = 'Nothing saved yet.';
        list.appendChild(empty);
        return;
    }
    rows.forEach((row) => {
        const item = document.createElement('div');
        item.className = 'show-row';
        item.innerHTML = '<div class="show-row-name"></div>' +
            '<div class="show-row-when"></div>' +
            '<button class="btn" type="button" data-open>Open</button>' +
            '<button class="btn danger" type="button" data-delete>Delete</button>';
        item.querySelector('.show-row-name').textContent = row.name;
        item.querySelector('.show-row-when').textContent = cloudWhen(row.saved_at);
        item.querySelector('[data-open]').addEventListener('click', () => {
            cloudOpen(row.score, row.id);
        });
        item.querySelector('[data-delete]').addEventListener('click', () => {
            if (!globalThis.confirm('Delete "' + row.name + '"? This cannot be undone.')) return;
            cloudStoreDelete(row.id);
            cloudRenderShows();
        });
        list.appendChild(item);
    });
}

function cloudStartError(text) {
    document.getElementById('startError').textContent = text || '';
}

function cloudOpen(score, id) {
    const rig = score.rig && Array.isArray(score.rig.tracks) ? score.rig : cloud.rig;
    if (!rig) {
        cloudStartError('That show carries no rig, so there is nothing to pose.');
        return;
    }
    cloud.score = score;
    cloud.id = id || null;
    cloud.rig = rig;
    if (score.calibration) {
        cloud.calibration = score.calibration;
        cloud.verified = !!score.calibration.verified;
    }
    cloudRenderWhere();
    cloudScreen('video');
}

function cloudCreate() {
    const name = document.getElementById('newName').value.trim();
    if (!name) { cloudStartError('Give the show a name first.'); return; }
    if (!cloud.rig) { cloudStartError('Choose a rig first.'); return; }
    cloudStartError('');
    const score = scoreNew(name, cloud.rig, {});
    score.calibration = cloud.calibration;
    cloudOpen(score, null);
}

function cloudRenderWhere() {
    const where = [];
    if (cloud.rig) where.push(cloud.rig.name);
    if (cloud.calibration) {
        where.push(cloud.verified
            ? 'timings measured on a rig'
            : 'timings unverified - shipped default');
    }
    document.getElementById('showWhere').textContent = where.join(' · ');
}

// ===== video and moments =====

function cloudClock(seconds) {
    const total = Math.max(0, Number(seconds) || 0);
    const mins = Math.floor(total / 60);
    const rest = total - mins * 60;
    const whole = Math.floor(rest);
    const frac = Math.round((rest - whole) * 10);
    return mins + ':' + String(whole).padStart(2, '0') + (frac ? '.' + frac : '');
}

// The tightest gap in the show, which is what decides whether this cut list
// can carry any movement at all.
function cloudShortestGap(score) {
    const gaps = scoreGaps(score);
    if (!gaps.length) return null;
    const moments = score.moments;
    let best = 0;
    gaps.forEach((gap, i) => { if (gap.seconds < gaps[best].seconds) best = i; });
    return {
        seconds: gaps[best].seconds,
        from: cloudClock(moments[best].at_s),
        to: cloudClock(moments[best + 1].at_s)
    };
}

function cloudTimelinePercent(at, duration) {
    const span = Number(duration) || 0;
    if (!(span > 0)) return 0;
    return Math.max(0, Math.min(100, (Number(at) || 0) / span * 100));
}

function cloudApplyTimes(text) {
    const duration = Number((cloud.score.video || {}).duration_s) || 0;
    const parsed = scoreParseTimes(text, duration);
    if (parsed.error) return { error: parsed.error };
    // A show always opens at 0: the rig has to be somewhere when the video
    // starts, and that pose is a moment like any other.
    const times = parsed.times.slice();
    if (!times.length || times[0] > 0.0005) times.unshift(0);
    cloud.score = scoreMomentsFromTimes(cloud.score, times);
    return { error: '' };
}

function cloudRenderTimeline() {
    const line = document.getElementById('timeline');
    const duration = Number((cloud.score.video || {}).duration_s) || 0;
    const tight = cloudShortestGap(cloud.score);
    line.innerHTML = '';
    cloud.score.moments.forEach((moment, i) => {
        const gaps = scoreGaps(cloud.score);
        const gap = gaps[i];
        const pin = document.createElement('div');
        pin.className = 'timeline-pin' +
            (gap && tight && gap.seconds === tight.seconds ? ' tight' : '');
        pin.style.left = cloudTimelinePercent(moment.at_s, duration) + '%';
        line.appendChild(pin);
        const label = document.createElement('div');
        label.className = 'timeline-label';
        label.style.left = cloudTimelinePercent(moment.at_s, duration) + '%';
        label.textContent = cloudClock(moment.at_s);
        line.appendChild(label);
    });
}

function cloudRenderMoments() {
    const list = document.getElementById('momentList');
    list.innerHTML = '';
    document.getElementById('momentCount').textContent =
        String(cloud.score.moments.length);
    cloud.score.moments.forEach((moment) => {
        const row = document.createElement('div');
        row.className = 'show-row';
        row.innerHTML = '<div class="show-row-name mono"></div>' +
            '<button class="btn danger" type="button" data-drop>Remove</button>';
        row.querySelector('.show-row-name').textContent = cloudClock(moment.at_s);
        const drop = row.querySelector('[data-drop]');
        if (moment.at_s === 0) {
            drop.disabled = true;
            drop.title = 'The show has to start somewhere.';
        }
        drop.addEventListener('click', () => {
            const times = cloud.score.moments
                .filter((m) => m.id !== moment.id).map((m) => m.at_s);
            cloud.score = scoreMomentsFromTimes(cloud.score, times);
            cloudRenderMomentsScreen();
        });
        list.appendChild(row);
    });
    const tight = cloudShortestGap(cloud.score);
    document.getElementById('gapNote').textContent = tight
        ? 'Shortest gap ' + tight.seconds.toFixed(2) + ' s, between ' +
          tight.from + ' and ' + tight.to + '. That is the one that will limit how far a shape can go.'
        : 'Mark at least one change to give the rig something to do.';
}

function cloudRenderMomentsScreen() {
    document.getElementById('timesBox').value =
        cloud.score.moments.filter((m) => m.at_s > 0)
            .map((m) => cloudClock(m.at_s)).join('\n');
    cloudRenderTimeline();
    cloudRenderMoments();
}

function cloudVideoPicked(file) {
    const url = URL.createObjectURL(file);
    const probe = document.getElementById('video');
    probe.src = url;
    probe.onloadedmetadata = () => {
        cloud.score.video = {
            name: file.name,
            duration_s: Math.round(probe.duration * 1000) / 1000,
            width: probe.videoWidth,
            height: probe.videoHeight,
            fps: 0
        };
        cloud.videoUrl = url;
        document.getElementById('videoSummary').textContent =
            file.name + ' · ' + cloudClock(probe.duration) + ' · ' +
            probe.videoWidth + ' × ' + probe.videoHeight;
        document.getElementById('videoNext').disabled = false;
    };
    probe.onerror = () => {
        document.getElementById('videoSummary').textContent =
            'This browser cannot play that file. Try an MP4.';
    };
}

function cloudBootVideoAndMoments() {
    document.getElementById('videoFile').addEventListener('change', (e) => {
        const file = e.target.files && e.target.files[0];
        if (file) cloudVideoPicked(file);
    });
    document.getElementById('videoBack')
        .addEventListener('click', () => cloudScreen('start'));
    document.getElementById('videoNext').addEventListener('click', () => {
        const player = document.getElementById('momentVideo');
        if (cloud.videoUrl) player.src = cloud.videoUrl;
        cloudApplyTimes('');
        cloudRenderMomentsScreen();
        cloudScreen('moments');
    });

    const player = document.getElementById('momentVideo');
    const playPause = document.getElementById('playPause');
    playPause.addEventListener('click', () => {
        if (player.paused) { player.play(); playPause.textContent = 'Pause'; }
        else { player.pause(); playPause.textContent = 'Play'; }
    });
    player.addEventListener('timeupdate', () => {
        document.getElementById('videoClock').textContent =
            cloudClock(player.currentTime) + ' / ' + cloudClock(player.duration || 0);
    });
    document.getElementById('markBtn').addEventListener('click', () => {
        const times = cloud.score.moments.map((m) => m.at_s)
            .concat([Math.round(player.currentTime * 100) / 100]);
        cloud.score = scoreMomentsFromTimes(cloud.score,
            scoreParseTimes(times.join('\n'), cloud.score.video.duration_s).times);
        cloudRenderMomentsScreen();
    });
    document.getElementById('useTimesBtn').addEventListener('click', () => {
        const out = cloudApplyTimes(document.getElementById('timesBox').value);
        document.getElementById('momentsError').textContent = out.error;
        if (!out.error) cloudRenderMomentsScreen();
    });
    document.getElementById('momentsBack')
        .addEventListener('click', () => cloudScreen('video'));
    document.getElementById('momentsNext').addEventListener('click', () => {
        cloud.moment = cloud.score.moments[0].id;
        cloudRenderShapeScreen();
        cloudScreen('shape');
    });
}

// ===== the shape screen =====

const CLOUD_RAIL_PX = 560;

function cloudMoment(id) {
    return cloud.score.moments.filter((m) => m.id === id)[0] || null;
}

// A drag moves one pillar and leaves the shape intact. That matters: a pose
// that remembers it was "Spread evenly" can be re-solved if the rig's track
// length or pillar count changes later, and a bare list of metres cannot.
function cloudNudgeFor(rig, pose, pillarNumber, targetD) {
    const base = shapePose(rig, pose.shape || 'together', pose.amount || 0, {});
    const index = rigPillars(rig).findIndex((p) => p.number === pillarNumber);
    if (index < 0) return Object.assign({}, pose.nudge || {});
    const next = Object.assign({}, pose.nudge || {});
    const by = Math.round((targetD - base[index]) * 1e6) / 1e6;
    // Zero is not stored: an empty nudge is how the score says "this is just
    // the shape", and a sprinkling of 0s would hide that.
    if (by === 0) delete next[String(pillarNumber)];
    else next[String(pillarNumber)] = by;
    return next;
}

function cloudFitVerdict(score, rig, calibration, momentId) {
    const cap = TIME_CAP_DEFAULT;
    const velocity = showCompileVelocity(score, rig, calibration, cap) || cap;
    const row = showCompileMoments(score, rig, calibration, velocity)
        .filter((m) => m.id === momentId)[0];
    if (!row) return { ok: false, title: 'No such moment', body: '', seconds: null, gap: 0 };
    if (row.distance === 0) {
        return { ok: true, title: 'Nothing to do here',
                 body: 'The rig is already in this shape, so this moment just holds it.',
                 seconds: 0, gap: row.gap };
    }
    if (row.seconds === null) {
        return { ok: false, title: 'Cannot say how long this takes',
                 body: 'This rig has no usable measurements, so no time can be predicted. ' +
                       'Open the show on the rig once and it will learn.',
                 seconds: null, gap: row.gap };
    }
    if (row.blocking) {
        return { ok: false, title: 'Will not make it',
                 body: 'This move needs ' + row.seconds.toFixed(2) + ' s and the video gives ' +
                       row.gap.toFixed(2) + ' s. Pull how far back, or ask for a longer gap.',
                 seconds: row.seconds, gap: row.gap };
    }
    return { ok: true, title: 'Fits the gap',
             body: 'The rig reaches this shape with ' +
                   Math.max(0, row.gap - row.seconds).toFixed(2) +
                   ' s spare before the next cut.',
             seconds: row.seconds, gap: row.gap };
}

function cloudRailMetres(rig, trackIndex, px) {
    return px / CLOUD_RAIL_PX * rig.tracks[trackIndex].length_m;
}

function cloudRenderRails(d) {
    const host = document.getElementById('railHost');
    const rig = cloud.rig;
    const problems = showPoseProblems(rig, d);
    const bad = {};
    problems.forEach((p) => (p.pillars || []).forEach((n) => { bad[n] = true; }));
    host.innerHTML = '';
    rig.tracks.forEach((track, ti) => {
        const label = document.createElement('div');
        label.className = 'control-label';
        label.textContent = track.name + ' · ' + track.length_m.toFixed(2) + ' m';
        host.appendChild(label);
        const rail = document.createElement('div');
        rail.className = 'rail';
        rail.innerHTML = '<div class="rail-line"></div>';
        const scale = CLOUD_RAIL_PX / track.length_m;
        rigPillars(rig).forEach((p, index) => {
            if (p.track !== ti) return;
            const box = document.createElement('div');
            box.className = 'rail-pillar' + (bad[p.number] ? ' bad' : '');
            box.style.width = (rig.pillar_width_m * scale) + 'px';
            box.style.left = ((p.home_s + d[index] - rig.pillar_width_m / 2) * scale) + 'px';
            box.textContent = String(p.number);
            box.addEventListener('pointerdown', (event) => {
                event.preventDefault();
                box.setPointerCapture(event.pointerId);
                const startX = event.clientX;
                const startD = d[index];
                const move = (e) => {
                    const target = startD + cloudRailMetres(rig, ti, e.clientX - startX);
                    const moment = cloudMoment(cloud.moment);
                    const pose = moment.pose;
                    if (pose.kind !== 'shape') return;
                    const nudge = cloudNudgeFor(rig, pose, p.number, target);
                    cloud.score = scoreMomentPose(cloud.score, cloud.moment,
                        Object.assign({}, pose, { nudge: nudge }));
                    cloudRenderShapeScreen();
                };
                const up = () => {
                    box.removeEventListener('pointermove', move);
                    box.removeEventListener('pointerup', up);
                };
                box.addEventListener('pointermove', move);
                box.addEventListener('pointerup', up);
            });
            rail.appendChild(box);
        });
        host.appendChild(rail);
    });
    document.getElementById('clearNote').textContent = problems.length
        ? problems[0].text : 'nothing overlaps';
    document.getElementById('clearNote').className =
        'pill ' + (problems.length ? 'warn' : 'ok');
}

function cloudRenderShapeScreen() {
    const moment = cloudMoment(cloud.moment);
    if (!moment) return;
    const pose = moment.pose;
    document.getElementById('shapeHeading').textContent =
        'What does it do at ' + cloudClock(moment.at_s) + '?';

    const list = document.getElementById('shapeList');
    list.innerHTML = '';
    shapeCatalogue().forEach((shape) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.setAttribute('aria-pressed', String(pose.shape === shape.id));
        button.innerHTML = '<b></b><span></span>';
        button.querySelector('b').textContent = shape.label;
        button.querySelector('span').textContent = shape.hint;
        button.addEventListener('click', () => {
            cloud.score = scoreMomentPose(cloud.score, cloud.moment,
                { kind: 'shape', shape: shape.id, amount: pose.amount || 0, nudge: {} });
            cloudRenderShapeScreen();
        });
        list.appendChild(button);
    });

    const slider = document.getElementById('howFar');
    slider.value = String(Math.round((pose.amount || 0) * 100));
    slider.oninput = () => {
        cloud.score = scoreMomentPose(cloud.score, cloud.moment,
            Object.assign({}, pose, { amount: Number(slider.value) / 100 }));
        cloudRenderShapeScreen();
    };

    cloudRenderRails(showCompilePose(cloud.rig, cloudMoment(cloud.moment)));

    const verdict = cloudFitVerdict(cloud.score, cloud.rig, cloud.calibration, cloud.moment);
    document.getElementById('verdictPanel').className =
        'panel shape-verdict ' + (verdict.ok ? 'ok' : 'bad');
    document.getElementById('verdictTitle').textContent = verdict.title;
    document.getElementById('verdictBody').textContent = verdict.body;
    document.getElementById('verdictNumbers').textContent = cloud.verified
        ? 'Predicted from measurements taken on a rig.'
        : 'Predicted from the shipped default timings - unverified until this show meets a rig.';
}

function cloudBootShape() {
    const step = (by) => {
        const at = cloud.score.moments.findIndex((m) => m.id === cloud.moment);
        const next = cloud.score.moments[at + by];
        if (!next) return;
        cloud.moment = next.id;
        cloudRenderShapeScreen();
    };
    document.getElementById('shapePrev').addEventListener('click', () => step(-1));
    document.getElementById('shapeNext').addEventListener('click', () => step(1));
    document.getElementById('toSimulate').addEventListener('click', () => {
        cloud.id = cloudStoreSave(cloud.score, cloud.id) || cloud.id;
        cloudRenderSimulateScreen();
        cloudScreen('simulate');
    });
}

// ===== where each pillar stands, for the 3D view =====

// Plan coordinates in metres, x right and y up, seen from above - the same
// frame rig_model.js uses. A pillar's position along its own track becomes a
// world point through rigPointAt, so a track at any angle needs no special
// case here and none in the 3D module either.
//
// `slice` and `of` say which column of the video frame this pillar shows:
// each track slices the frame across its own pillars, in order along the
// track, so a two-track rig shows the whole picture twice rather than half of
// it on each side.
function cloudPlacements(rig, d) {
    const screen = rig.screen || {};
    const pillars = rigPillars(rig);
    const alongTrack = {};
    rig.tracks.forEach((track, ti) => {
        alongTrack[ti] = pillars
            .map((p, index) => ({ index: index, home_s: p.home_s, track: p.track }))
            .filter((p) => p.track === ti)
            .sort((a, b) => a.home_s - b.home_s)
            .map((p) => p.index);
    });
    return pillars.map((pillar, index) => {
        const track = rig.tracks[pillar.track];
        const at = pillar.home_s + (d[index] || 0);
        const point = rigPointAt(track, at);
        const lane = alongTrack[pillar.track];
        return {
            number: pillar.number,
            x: point[0],
            y: point[1],
            deg: track.deg,
            width: Number(screen.width_m) || rig.pillar_width_m,
            height: Number(screen.height_m) || 1,
            bottom: Number(screen.bottom_m) || 0,
            slice: lane.indexOf(index),
            of: lane.length
        };
    });
}

// ===== simulate =====

let cloudSim = { preview: null, playing: false, t: 0, raf: 0, last: 0 };

function cloudSimVelocity() {
    return showCompileVelocity(cloud.score, cloud.rig, cloud.calibration,
                               TIME_CAP_DEFAULT) || TIME_CAP_DEFAULT;
}

function cloudSimDuration() {
    const video = Number((cloud.score.video || {}).duration_s) || 0;
    const last = cloud.score.moments[cloud.score.moments.length - 1].at_s;
    return Math.max(video, last);
}

function cloudSimDraw() {
    const velocity = cloudSimVelocity();
    const d = showCompilePoseAt(cloud.score, cloud.rig, cloud.calibration,
                               velocity, cloudSim.t);
    if (cloudSim.preview) cloudSim.preview.setPose(d);
    cloudRenderRailsInto('simRails', d);
    const duration = cloudSimDuration();
    document.getElementById('simClock').textContent =
        cloudClock(cloudSim.t) + ' / ' + cloudClock(duration);
    document.getElementById('simScrub').value =
        String(duration > 0 ? Math.round(cloudSim.t / duration * 1000) : 0);
    let at = cloud.score.moments[0];
    cloud.score.moments.forEach((m) => { if (m.at_s <= cloudSim.t) at = m; });
    const label = at.pose.kind === 'custom'
        ? 'Custom' : showCompileShapeLabel(at.pose.shape);
    document.getElementById('simMoment').textContent =
        cloudClock(at.at_s) + ' · ' + label;
}

function cloudSimSeek(t) {
    cloudSim.t = Math.max(0, Math.min(cloudSimDuration(), t));
    const player = document.getElementById('momentVideo');
    if (player && Number.isFinite(player.duration)) {
        player.currentTime = Math.min(player.duration, cloudSim.t);
    }
    cloudSimDraw();
}

function cloudSimTick(now) {
    if (!cloudSim.playing) return;
    const step = cloudSim.last ? (now - cloudSim.last) / 1000 : 0;
    cloudSim.last = now;
    cloudSim.t += step;
    if (cloudSim.t >= cloudSimDuration()) {
        cloudSim.t = cloudSimDuration();
        cloudSimStop();
        cloudSimDraw();
        return;
    }
    cloudSimDraw();
    cloudSim.raf = requestAnimationFrame(cloudSimTick);
}

function cloudSimStop() {
    cloudSim.playing = false;
    cloudSim.last = 0;
    if (cloudSim.raf) cancelAnimationFrame(cloudSim.raf);
    cloudSim.raf = 0;
    const player = document.getElementById('momentVideo');
    if (player) player.pause();
    document.getElementById('simPlay').textContent = 'Play';
}

function cloudSimStart() {
    if (cloudSim.t >= cloudSimDuration()) cloudSim.t = 0;
    cloudSim.playing = true;
    cloudSim.last = 0;
    const player = document.getElementById('momentVideo');
    if (player && cloud.videoUrl) {
        player.currentTime = cloudSim.t;
        player.play();
    }
    document.getElementById('simPlay').textContent = 'Pause';
    cloudSim.raf = requestAnimationFrame(cloudSimTick);
}

// The same rail drawing the shape screen uses, pointed at another host, so a
// pose reads identically whichever screen you are on.
function cloudRenderRailsInto(hostId, d) {
    const keep = document.getElementById('railHost');
    const host = document.getElementById(hostId);
    if (!host) return;
    const saved = keep ? keep.id : null;
    if (keep) keep.id = '__railHostParked';
    host.id = 'railHost';
    cloudRenderRails(d);
    host.id = hostId;
    if (keep) keep.id = saved;
}

function cloudRenderSimulateScreen() {
    const note = cloud.verified
        ? 'Every second here comes from runs measured on a rig, so what you see is what it will do.'
        : 'These timings are the shipped default, not this rig’s. The shapes are right; ' +
          'the seconds are a guess until the show meets hardware.';
    document.getElementById('simulateNote').textContent = note;
    if (!cloudSim.preview && window.createShowPreview3D) {
        cloudSim.preview = window.createShowPreview3D({
            host: document.getElementById('preview3d'),
            video: document.getElementById('momentVideo'),
            rig: cloud.rig
        });
    }
    if (cloudSim.preview) {
        cloudSim.preview.setRig(cloud.rig);
        cloudSim.preview.setActive(true);
    }
    cloudSimSeek(0);
}

function cloudBootSimulate() {
    document.getElementById('simPlay').addEventListener('click', () => {
        if (cloudSim.playing) cloudSimStop();
        else cloudSimStart();
    });
    document.getElementById('simReset').addEventListener('click', () => {
        if (cloudSim.preview) cloudSim.preview.resetView();
    });
    document.getElementById('simScrub').addEventListener('input', (e) => {
        cloudSimStop();
        cloudSimSeek(Number(e.target.value) / 1000 * cloudSimDuration());
    });
    document.getElementById('simBack').addEventListener('click', () => {
        cloudSimStop();
        if (cloudSim.preview) cloudSim.preview.setActive(false);
        cloudRenderShapeScreen();
        cloudScreen('shape');
    });
    document.getElementById('simToScore').addEventListener('click', () => {
        cloudSimStop();
        if (cloudSim.preview) cloudSim.preview.setActive(false);
        cloudRenderScoreScreen();
        cloudScreen('score');
    });
}

// ===== the score screen and export =====

function cloudExportName(score, kind) {
    // Anything that is not filename-safe becomes a separator rather than
    // vanishing: "Act 1 / Act 2" should read Act-1-Act-2, not Act1Act2, and
    // two different names should not collapse onto one file.
    const base = String((score && score.name) || '')
        .replace(/[^A-Za-z0-9 _-]+/g, '-')
        .trim()
        .replace(/[\s-]+/g, '-')
        .replace(/^[-.]+|[-.]+$/g, '')
        .slice(0, 60)
        .replace(/[-.]+$/g, '') || 'show';
    return base + (kind === 'template' ? '.json' : '.show.json');
}

function cloudDownload(text, filename) {
    const blob = new Blob([text], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
}

function cloudRenderScoreScreen() {
    const velocity = cloudSimVelocity();
    const rows = showCompileMoments(cloud.score, cloud.rig, cloud.calibration, velocity);
    const problems = showCompileProblems(cloud.score, cloud.rig, cloud.calibration,
                                         TIME_CAP_DEFAULT);
    const blocking = problems.filter((p) => p.blocking);

    const panel = document.getElementById('problemPanel');
    panel.hidden = !blocking.length;
    document.getElementById('problemTitle').textContent = blocking.length === 1
        ? '1 moment needs a change'
        : blocking.length + ' moments need a change';
    const list = document.getElementById('problemList');
    list.innerHTML = '';
    blocking.forEach((problem) => {
        const row = document.createElement('div');
        row.className = 'show-row';
        row.innerHTML = '<div class="show-row-name"></div>' +
            '<button class="btn" type="button" data-go>Open this moment</button>';
        row.querySelector('.show-row-name').textContent = problem.text;
        row.querySelector('[data-go]').addEventListener('click', () => {
            cloud.moment = problem.moment;
            cloudRenderShapeScreen();
            cloudScreen('shape');
        });
        list.appendChild(row);
    });

    const host = document.getElementById('scoreRows');
    host.innerHTML = '';
    cloud.score.moments.forEach((moment, i) => {
        const row = rows[i];
        const line = document.createElement('div');
        line.className = 'score-row' + (row.blocking ? ' bad' : '');
        const label = moment.pose.kind === 'custom'
            ? 'Custom' : showCompileShapeLabel(moment.pose.shape);
        const far = moment.pose.kind === 'custom'
            ? 'dragged by hand'
            : Math.round((moment.pose.amount || 0) * 100) + '% of the way';
        const nudged = moment.pose.nudge && Object.keys(moment.pose.nudge).length
            ? ', one pillar moved' : '';
        line.innerHTML = '<div class="mono"></div><div></div><div class="mono"></div><div></div>';
        const cells = line.children;
        cells[0].textContent = cloudClock(moment.at_s);
        cells[1].textContent = label + ' · ' + far + nudged;
        cells[2].textContent = row.distance === 0 ? '—'
            : (row.seconds === null ? '?' : row.seconds.toFixed(1)) +
              ' / ' + row.gap.toFixed(1) + ' s';
        const pill = document.createElement('span');
        pill.className = 'pill ' + (row.blocking ? 'warn' : 'ok');
        pill.textContent = row.distance === 0 ? 'holds still'
            : (row.blocking ? 'needs a change' : 'fits');
        cells[3].appendChild(pill);
        host.appendChild(line);
    });

    const verified = document.getElementById('scoreVerified');
    verified.className = 'pill ' + (cloud.verified ? 'ok' : 'warn');
    verified.textContent = cloud.verified ? 'timings verified' : 'timings unverified';
    document.getElementById('exportNote').textContent = blocking.length
        ? 'The show file exports either way, so you can keep working. SMCI will not run it until these are fixed.'
        : 'Open the show file in SMCI on the rig. It cuts the video, loads the clips and sets the drive speed itself; the template below is only for an engineer to read.';
}

function cloudBootScore() {
    document.getElementById('exportShow').addEventListener('click', () => {
        cloud.score.calibration = cloud.calibration;
        cloud.id = cloudStoreSave(cloud.score, cloud.id) || cloud.id;
        cloudDownload(scoreWrite(cloud.score), cloudExportName(cloud.score, 'show'));
    });
    document.getElementById('exportTemplate').addEventListener('click', () => {
        const out = showCompile(cloud.score, cloud.rig, cloud.calibration,
                                TIME_CAP_DEFAULT);
        if (!out.template) {
            globalThis.alert('This show cannot be compiled yet - fix the moments listed above first.');
            return;
        }
        cloudDownload(JSON.stringify(out.template, null, 2),
                      cloudExportName(cloud.score, 'template'));
    });
    document.getElementById('scoreBack').addEventListener('click', () => {
        cloudRenderSimulateScreen();
        cloudScreen('simulate');
    });
}

// ===== boot =====

async function cloudLoadCalibration() {
    try {
        const resp = await fetch('/api/cloud-show/calibration', { cache: 'no-store' });
        const body = await resp.json();
        cloud.calibration = { samples: body.movement_samples || [],
                              rig_name: body.rig_name || '',
                              captured_at: body.captured_at || '',
                              verified: !!body.verified };
        cloud.verified = !!body.verified;
    } catch (e) {
        cloud.calibration = null;
        cloud.verified = false;
    }
}

async function cloudLoadRigs() {
    try {
        const resp = await fetch('/cloud-show/starter-rigs.json', { cache: 'no-store' });
        const rigs = await resp.json();
        cloud.rigs = Array.isArray(rigs) ? rigs : [];
    } catch (e) {
        cloud.rigs = [];
    }
}

function cloudReadFile(input, onText) {
    const file = input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => onText(String(reader.result));
    reader.onerror = () => cloudStartError('That file could not be read.');
    reader.readAsText(file);
    input.value = '';
}

function cloudBootStart() {
    cloud.storageOk = !!cloudStorage();
    document.getElementById('storageNote').hidden = cloud.storageOk;
    document.getElementById('createBtn')
        .addEventListener('click', cloudCreate);
    document.getElementById('rigFile').addEventListener('change', (e) => {
        cloudReadFile(e.target, (text) => {
            const out = cloudReadRig(text);
            if (out.error) { cloudStartError(out.error); return; }
            cloudStartError('');
            cloud.rigs = cloud.rigs.concat([out.rig]);
            cloud.rig = out.rig;
            cloudRenderRigs();
        });
    });
    document.getElementById('showFile').addEventListener('change', (e) => {
        cloudReadFile(e.target, (text) => {
            const out = cloudImport(text);
            if (out.error) { cloudStartError(out.error); return; }
            cloudStartError('');
            cloudOpen(out.score, null);
        });
    });
    cloudRenderShows();
    cloudRenderRigs();
    cloudRenderWhere();
    cloudBootVideoAndMoments();
    cloudBootShape();
    cloudBootSimulate();
    cloudBootScore();
    cloudScreen('start');
}

if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('DOMContentLoaded', async () => {
        await Promise.all([cloudLoadCalibration(), cloudLoadRigs()]);
        cloudBootStart();
    });
}
