// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// How long moves take, and the order the drives start them in. The times are
// ported from template_builder.js and the order from ethercat_controller.py;
// here every input is passed in rather than read from the page or a drive, so
// the show editor's checks can ask. Parity tests hold each port to its
// original - if one of those changes, its test here fails.

// ===== move times (template_builder.js) =====

function rigMoveTimeSeconds(distance, velUnits, accelUnits, scaleK) {
    if (distance <= 0) return 0;
    if (!scaleK || scaleK <= 0) return 0;
    const v = Math.max(0, velUnits * scaleK);
    const a = Math.max(0, accelUnits * scaleK);
    if (v <= 0 || a <= 0) return 0;

    const tAccel = v / a;
    const dAccel = 0.5 * a * tAccel * tAccel;
    // Long enough to reach cruise, or a triangular profile that never does.
    if (distance >= 2 * dAccel) return (2 * tAccel) + ((distance - 2 * dAccel) / v);
    return 2 * Math.sqrt(distance / a);
}

// Binary search for the scale that reproduces the measured run.
function rigSolveScaleK(testDist, testDur, velUnits, accelUnits) {
    if (testDist <= 0 || testDur <= 0 || velUnits <= 0 || accelUnits <= 0) return 0;
    const timeAt = (k) => rigMoveTimeSeconds(testDist, velUnits, accelUnits, k);
    let lo = 0;
    let hi = 1;
    while (timeAt(hi) > testDur && hi < 1e6) hi *= 2;
    if (hi >= 1e6) return 0;
    for (let i = 0; i < 40; i++) {
        const mid = (lo + hi) / 2;
        if (timeAt(mid) > testDur) lo = mid;
        else hi = mid;
    }
    return (lo + hi) / 2;
}

// The machine's calibration run (config.json's template_simulation_speed_test)
// and the speeds this show asks for, on one axis. null when the machine was
// never calibrated: every time is then an estimate.
function rigSimParams(calibration, velocity, accel, isRot) {
    if (!calibration) return null;
    const c = calibration;
    const cfgDist = parseFloat(isRot ? c.rotation_distance : c.movement_distance) || 0;
    const cfgDur = parseFloat(isRot ? c.rotation_duration : c.movement_duration) || 0;
    const cfgVel = parseFloat(isRot ? c.rotation_velocity : c.movement_velocity) || 0;
    const cfgAcc = parseFloat(isRot ? c.rotation_accel : c.movement_accel) || 0;
    if (cfgDist <= 0 || cfgDur <= 0 || cfgVel <= 0 || cfgAcc <= 0) return null;

    const curVel = parseFloat(velocity) || cfgVel;
    const curAcc = parseFloat(accel) || cfgAcc;
    const scaleK = rigSolveScaleK(cfgDist, cfgDur, cfgVel, cfgAcc);
    if (scaleK <= 0) return null;
    return { curVel, curAcc, scaleK };
}

// Slaves the operator did not order explicitly follow on behind in index
// order, so every slave has a place in the queue.
function rigNormalizeMoveOrder(count, orderList) {
    const list = Array.isArray(orderList)
        ? orderList.filter(i => Number.isInteger(i) && i >= 0 && i < count)
        : [];
    const used = new Set(list);
    const remaining = [];
    for (let i = 0; i < count; i++) {
        if (!used.has(i)) remaining.push(i);
    }
    return list.concat(remaining);
}

// One slave's move, in milliseconds. 600 ms is the placeholder an
// uncalibrated machine gets, as it does in the builder.
function rigMoveDurationMs(distance, params) {
    if (distance <= 0) return 0;
    if (!params) return 600;
    return rigMoveTimeSeconds(distance, params.curVel, params.curAcc, params.scaleK) * 1000;
}

// When slaves start one after another rather than together, each one's own
// travel time is offset by its place in the queue.
function rigStaggerProfile(startPos, targetPos, slaveDelayMs, orderList, params) {
    const count = Math.max(startPos.length, targetPos.length);
    const order = rigNormalizeMoveOrder(count, orderList);
    const perSlaveMs = [];
    const offsetsMs = new Array(count).fill(0);
    for (let i = 0; i < count; i++) {
        const dist = Math.abs((targetPos[i] || 0) - (startPos[i] || 0));
        perSlaveMs.push(rigMoveDurationMs(dist, params));
    }
    order.forEach((slaveIdx, orderIdx) => { offsetsMs[slaveIdx] = orderIdx * slaveDelayMs; });
    let totalMs = 0;
    for (let i = 0; i < count; i++) {
        if (perSlaveMs[i] > 0) totalMs = Math.max(totalMs, offsetsMs[i] + perSlaveMs[i]);
    }
    return { perSlaveMs, offsetsMs, totalMs };
}

// How long one step takes on the movement axis: the slowest slave, plus the
// queue if they start one after another.
function rigStepMoveTimeMs(startPos, targetPos, params, product, slaveDelayMs) {
    const from = startPos || [];
    const to = targetPos || [];
    const dists = [];
    for (let i = 0; i < from.length; i++) dists.push(Math.abs((to[i] || 0) - (from[i] || 0)));
    const moving = dists.filter(d => d > 0.0001);
    if (moving.length === 0) return 0;

    if (!params) return 600;   // uncalibrated rig: a placeholder, not a claim

    const moveTimes = moving
        .map(d => rigMoveTimeSeconds(d, params.curVel, params.curAcc, params.scaleK))
        .filter(t => t > 0);
    if (moveTimes.length === 0) return 600;

    // HMRS drives its pillars together; everything else queues them.
    if (product === 'hmrs') {
        return Math.max(120, Math.max(...moveTimes) * 1000);
    }
    const profile = rigStaggerProfile(from, to, slaveDelayMs, null, params);
    return Math.max(120, profile.totalMs);
}

// How far a move of `distance` has gone `tMs` after it started, on the same
// trapezoid rigMoveTimeSeconds times: accelerate, cruise, brake. On an
// uncalibrated machine, a straight line over the placeholder 600 ms.
function rigDistanceAt(distance, params, tMs) {
    if (distance <= 0 || tMs <= 0) return 0;
    if (!params) return Math.min(distance, distance * tMs / 600);
    const total = rigMoveTimeSeconds(distance, params.curVel, params.curAcc, params.scaleK);
    const t = tMs / 1000;
    if (total <= 0 || t >= total) return distance;
    const v = params.curVel * params.scaleK;
    const a = params.curAcc * params.scaleK;
    const tAccel = v / a;
    const dAccel = 0.5 * a * tAccel * tAccel;
    if (distance >= 2 * dAccel) {
        if (t < tAccel) return 0.5 * a * t * t;
        if (t < total - tAccel) return dAccel + v * (t - tAccel);
    } else if (t < total / 2) {
        return 0.5 * a * t * t;
    }
    const left = total - t;
    return distance - 0.5 * a * left * left;
}

// ===== start order (ethercat_controller.py calculate_move_order) =====

// The drive process reorders a staggered step before starting it. It reasons
// on the raw values, as one list across every track, each slave in its own
// sign - right or wrong: an order worked out this way is what drove pillar 4
// into its neighbours. `current` and `target` hold one value per slave; the
// result is slave indices in the order they start. The drive passes its own
// encoder readings as `current`, a few microns off the saved values, and at a
// tie that can change its answer - so the show editor replays every order a
// reading that close could produce (showStartOrders), not only this one.
// Adding floats the way the drive process adds them. CPython's sum() carries
// a running correction for what each addition lost (Neumaier), so summing
// 0, 0.1, 0.2, 0.3 gives exactly 0.6 where a plain loop gives
// 0.6000000000000001. The mean of a step's positions is a sum, and on an even
// spread the pillars either side of it sit the same distance away, so that
// last bit is the whole answer: added plainly, this editor would predict one
// order and the drives would run another. SMCI runs on Python 3.13, where
// sum() has done this since 3.12.
function rigSum(values) {
    let sum = 0;
    let c = 0;
    for (let i = 0; i < values.length; i++) {
        const x = values[i];
        const t = sum + x;
        c += Math.abs(sum) >= Math.abs(x) ? (sum - t) + x : (x - t) + sum;
        sum = t;
    }
    return sum + c;
}

// Whether the drive reads a move as spreading the slaves apart or bringing
// them together: the variance of where they are against the variance of where
// they are going. The order rule turns around on it, so the panel shows it.
function rigMoveIsSpreading(current, target) {
    const n = target.length;
    if (n <= 1) return false;
    const cMean = rigSum(current) / n;
    const tMean = rigSum(target) / n;
    const cVar = rigSum(current.map(v => (v - cMean) ** 2)) / n;
    const tVar = rigSum(target.map(v => (v - tMean) ** 2)) / n;
    return tVar > cVar + 1e-6;
}

function rigRuntimeMoveOrder(current, target) {
    const n = target.length;
    if (n <= 1) return Array.from({ length: n }, (_, i) => i);

    const tMean = rigSum(target) / n;
    const spreading = rigMoveIsSpreading(current, target);

    const dir = [];
    for (let i = 0; i < n; i++) {
        const delta = target[i] - current[i];
        dir.push(delta < -0.0001 ? 'L' : (delta > 0.0001 ? 'R' : '0'));
    }
    const far = target.map(t => Math.abs(t - tMean));

    const succ = Array.from({ length: n }, () => []);
    const indeg = new Array(n).fill(0);
    const edge = (i, j) => { succ[i].push(j); indeg[j]++; };
    for (let i = 0; i < n; i++) {
        for (let j = 0; j < n; j++) {
            if (i === j || dir[i] === '0' || dir[j] === '0') continue;
            if (Math.abs(current[i] - current[j]) < 0.001) {
                if (spreading) {
                    if (far[i] > far[j]) edge(i, j);
                    else if (far[j] > far[i]) edge(j, i);
                    else if (dir[i] === 'R' && dir[j] === 'R' && i > j) edge(i, j);
                    else if (dir[i] === 'L' && dir[j] === 'L' && i < j) edge(i, j);
                } else {
                    if (far[i] < far[j]) edge(i, j);
                    else if (far[j] < far[i]) edge(j, i);
                    else if (dir[i] === 'R' && dir[j] === 'R' && i > j) edge(i, j);
                    else if (dir[i] === 'L' && dir[j] === 'L' && i < j) edge(i, j);
                }
            } else if (dir[i] === 'R' && current[i] < current[j] && target[i] >= current[j]) {
                if (spreading) edge(i, j); else edge(j, i);
            } else if (dir[i] === 'L' && current[i] > current[j] && target[i] <= current[j]) {
                if (spreading) edge(i, j); else edge(j, i);
            }
        }
    }

    const right = [];
    const left = [];
    for (let i = 0; i < n; i++) {
        if (indeg[i] === 0 && dir[i] !== '0') (dir[i] === 'R' ? right : left).push(i);
    }
    if (spreading) {
        right.sort((x, y) => (far[y] - far[x]) || (y - x));
        left.sort((x, y) => (far[y] - far[x]) || (x - y));
    } else {
        right.sort((x, y) => (far[x] - far[y]) || (y - x));
        left.sort((x, y) => (far[x] - far[y]) || (x - y));
    }
    const queue = right.concat(left);

    const order = [];
    while (queue.length) {
        const u = queue.shift();
        order.push(u);
        for (const v of succ[u]) {
            indeg[v]--;
            if (indeg[v] !== 0) continue;
            let placed = false;
            // Only a spreading step re-sorts what it releases; a converging
            // one queues it at the back. That is the drive's rule, kept as is.
            if (spreading) {
                for (let k = 0; k < queue.length && !placed; k++) {
                    const q = queue[k];
                    if (far[v] > far[q]) placed = true;
                    else if (far[v] === far[q]) {
                        if (dir[v] === 'R' && dir[q] === 'L') placed = true;
                        else if (dir[v] === dir[q] &&
                                 ((dir[v] === 'R' && v > q) || (dir[v] === 'L' && v < q))) placed = true;
                    }
                    if (placed) queue.splice(k, 0, v);
                }
            }
            if (!placed) queue.push(v);
        }
    }
    for (let i = 0; i < n; i++) {
        if (dir[i] === '0' && !order.includes(i)) order.push(i);
    }
    // A cycle leaves slaves unplaced; the drive then falls back to slave order.
    if (order.length !== n) return Array.from({ length: n }, (_, i) => i);
    return order;
}
