// The 3D view, driven by cloudPlacements.
//
// Grown from template-editor/rig-preview-3d.js: the video-texture handling and
// the lighting are that module's, and the rig building is replaced, because a
// rig here has tracks at any origin and angle rather than one rail.
//
// Plan coordinates are x right, y up, seen from above. Three.js has y up in
// the world, so a plan point (x, y) becomes (x, height, -y).

import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';

export function createShowPreview3D({ host, video, rig }) {
    let renderer;
    try {
        renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
    } catch (error) {
        host.textContent = 'The 3D view needs WebGL, which this browser has turned off. ' +
            'The plan view above shows the same poses.';
        return { setRig() {}, setPose() {}, setActive() {}, resetView() {} };
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0xe5ebf0);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    host.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0xe5ebf0);
    const camera = new THREE.PerspectiveCamera(42, 1, 0.01, 500);
    const orbit = new OrbitControls(camera, renderer.domElement);
    orbit.enableDamping = true;
    orbit.dampingFactor = 0.08;
    orbit.minPolarAngle = 0.15;
    orbit.maxPolarAngle = Math.PI * 0.49;

    scene.add(new THREE.HemisphereLight(0xffffff, 0x9ba9b7, 2.2));
    const key = new THREE.DirectionalLight(0xffffff, 2.6);
    key.position.set(-4, 9, 8);
    scene.add(key);

    const group = new THREE.Group();
    scene.add(group);
    const metal = new THREE.MeshStandardMaterial({ color: 0x566471, metalness: 0.65, roughness: 0.34 });
    const rail = new THREE.MeshStandardMaterial({ color: 0x202a35, metalness: 0.55, roughness: 0.45 });

    let videoTexture = null;
    let movers = [];
    let current = rig;
    let active = false;
    let frame = 0;

    function screenMaterial(place) {
        // One texture, offset per pillar, so the picture is cut across the
        // track exactly as the LED wall will cut it.
        if (!videoTexture) {
            videoTexture = new THREE.VideoTexture(video);
            videoTexture.colorSpace = THREE.SRGBColorSpace;
        }
        const map = videoTexture.clone();
        map.needsUpdate = true;
        map.repeat.set(1 / place.of, 1);
        map.offset.set(place.slice / place.of, 0);
        return new THREE.MeshBasicMaterial({ map });
    }

    function buildRails() {
        current.tracks.forEach((track) => {
            const length = track.length_m;
            const bar = new THREE.Mesh(new THREE.BoxGeometry(length, 0.06, 0.12), rail);
            const mid = rigPointAt(track, length / 2);
            bar.position.set(mid[0], 0.03, -mid[1]);
            bar.rotation.y = -track.deg * Math.PI / 180;
            group.add(bar);
        });
    }

    function buildPillars() {
        movers = [];
        const places = cloudPlacements(current, showHomePose(current));
        places.forEach((place) => {
            const pillar = new THREE.Group();
            const post = new THREE.Mesh(
                new THREE.BoxGeometry(place.width, place.height, 0.08), metal);
            post.position.y = place.bottom + place.height / 2;
            pillar.add(post);
            const panel = new THREE.Mesh(
                new THREE.PlaneGeometry(place.width * 0.96, place.height * 0.96),
                screenMaterial(place));
            panel.position.set(0, place.bottom + place.height / 2, 0.05);
            pillar.add(panel);
            pillar.rotation.y = -place.deg * Math.PI / 180;
            group.add(pillar);
            movers.push(pillar);
        });
    }

    function setRig(next) {
        current = next;
        while (group.children.length) group.remove(group.children[0]);
        buildRails();
        buildPillars();
        resetView();
    }

    function setPose(d) {
        const places = cloudPlacements(current, d);
        places.forEach((place, i) => {
            if (movers[i]) movers[i].position.set(place.x, 0, -place.y);
        });
    }

    function resetView() {
        const places = cloudPlacements(current, showHomePose(current));
        const xs = places.map((p) => p.x);
        const ys = places.map((p) => p.y);
        const cx = (Math.min(...xs) + Math.max(...xs)) / 2;
        const cy = (Math.min(...ys) + Math.max(...ys)) / 2;
        const span = Math.max(2, Math.max(...xs) - Math.min(...xs),
                              Math.max(...ys) - Math.min(...ys));
        camera.position.set(cx - span * 0.2, span * 0.8, -cy + span * 1.4);
        orbit.target.set(cx, 0.8, -cy);
        orbit.update();
    }

    function resize() {
        const w = host.clientWidth || 640;
        const h = host.clientHeight || 360;
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
    }

    function tick() {
        if (!active) return;
        frame = requestAnimationFrame(tick);
        orbit.update();
        renderer.render(scene, camera);
    }

    function setActive(next) {
        active = !!next;
        if (active) { resize(); tick(); }
        else if (frame) { cancelAnimationFrame(frame); frame = 0; }
    }

    window.addEventListener('resize', () => { if (active) resize(); });
    setRig(rig);
    return { setRig, setPose, setActive, resetView };
}
