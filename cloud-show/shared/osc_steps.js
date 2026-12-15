// Generated copy - do not edit. Change the file under
// smci/ui/static/js/ and run:  py -3.13 scripts/sync_shared.py
// What each template step's OSC message carries.
//
// By default it is the step's own number, which is why step 3 fires clip 3.
// A template can turn that off and name a value per step instead, or leave a
// step's value empty to say "move the rig and leave the picture alone".
//
// This file exists because there are two builders - the shared page at
// /template and Simple UI's own - and the field name, the default and the
// parsing have to be the same in both. hmrs_roles.js exists for exactly the
// same reason, after the last rule kept in both by hand drifted apart.

// Whether this template numbers its own messages. True unless somebody has
// deliberately turned it off, so every template written before the toggle
// existed behaves as it always did.
function templateSendsDefaultOsc(template) {
    if (!template || typeof template !== 'object') return true;
    return template.oscDefault !== false;
}

// The step's value, in the shape an <input> wants: '' when there is none.
//
// Not `step.oscValue || ''`. Zero is a perfectly good clip slot and it is
// falsy, so that would show an empty box for a step the operator had set to
// 0 - and write the emptiness back on the next save.
function stepOscValue(step) {
    const raw = (step || {}).oscValue;
    if (raw === undefined || raw === null || raw === '') return '';
    return String(raw);
}

// The field to Object.assign onto a generated step, the way clip already is.
// An empty box writes no field at all rather than a null, because absent is
// what every template written before this looks like and the rule reads a
// missing field.
function oscValueField(value) {
    if (value === undefined || value === null) return {};
    const text = String(value).trim();
    if (text === '') return {};
    const n = Number(text);
    if (!Number.isInteger(n)) return {};
    return { oscValue: n };
}
