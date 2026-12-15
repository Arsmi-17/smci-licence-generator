// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
/* Which slave rotates a pillar and which one moves it, on an HMRS rig.
 *
 * HMRS pairs every pillar - one axis rotates it, one drives it along the
 * track - and the pairs are chained alternately down the bus. Which of the
 * two comes first is a fact about how the rig was wired, not about the
 * product, so it belongs to the template rather than to the code.
 *
 * It used to be decided in ten places: three copies of the generation loop,
 * two of the move-order mapping, three breakdown panels and three sets of
 * chip labels, each writing out `i * 2` and `i * 2 + 1` by hand across
 * template_builder.js and simpleui.js. Inverting the pairing meant finding
 * every one of them - and missing either half of the move-order pair would
 * have quietly dropped the order on the next save, which looks like nothing
 * happened rather than like a bug.
 *
 * The default is rotation on the even slave. That is what every template
 * written before this setting existed assumed, so an absent flag reads as the
 * old layout and nothing already on a rig changes behaviour.
 */

function hmrsRotationSlave(pillarIndex, inverse) {
    return pillarIndex * 2 + (inverse ? 1 : 0);
}

function hmrsMovementSlave(pillarIndex, inverse) {
    return pillarIndex * 2 + (inverse ? 0 : 1);
}

/* The pillar a movement slave belongs to, or -1 if that slave carries the
 * rotation axis instead. Move orders are stored in slave indices but edited
 * in pillar numbers, so this is the way back; both callers treat -1 as
 * "not mine" and drop it. */
function hmrsPillarOfMovementSlave(slaveIndex, inverse) {
    // Deliberately not coerced. A move order carrying a "1" rather than a 1 is
    // a file written by something that was not this editor, and guessing what
    // it meant is how the wrong motor gets moved.
    const i = slaveIndex;
    if (!Number.isInteger(i) || i < 0) return -1;
    // Movement is odd normally, even when inverted.
    if ((i % 2 === 0) !== !!inverse) return -1;
    return Math.floor(i / 2);
}

/* Everything a saved template needs to describe its slaves: the index lists
 * the motor process reads, and names that say what each index actually does
 * rather than what its position would normally imply. */
function hmrsSlaveRoles(pillarCount, inverse) {
    const names = [];
    const rotationSlaves = [];
    const movementSlaves = [];
    for (let i = 0; i < pillarCount; i++) {
        const rot = hmrsRotationSlave(i, inverse);
        const mov = hmrsMovementSlave(i, inverse);
        rotationSlaves.push(rot);
        movementSlaves.push(mov);
        names[rot] = 'Rotation ' + (i + 1);
        names[mov] = 'Movement ' + (i + 1);
    }
    return { names, rotationSlaves, movementSlaves };
}

/* The word the slave breakdown prints beside each list. It was hardcoded to
 * "even" for rotation and "odd" for movement, which the inverted layout turns
 * into a confident lie on the one screen an operator checks the wiring against. */
function hmrsParityWord(inverse, axis) {
    const even = (axis === 'rotation') ? !inverse : !!inverse;
    return even ? 'even' : 'odd';
}

/* Templates record it under one key; read it through here so a missing flag,
 * a string "false" from a form, or an older file all land on the old layout. */
function hmrsInverseFromMeta(meta) {
    if (!meta) return false;
    const v = meta.inverse_slave_order;
    return v === true || v === 1 || v === 'true';
}
