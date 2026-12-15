import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';

function createRigPreview3D({ host, video, getPose }) {
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
  } catch (error) {
    host.innerHTML = '<div class="rig-3d-error">3D view needs WebGL in this browser.</div>';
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
  orbit.screenSpacePanning = false;

  scene.add(new THREE.HemisphereLight(0xffffff, 0x9ba9b7, 2.2));
  const key = new THREE.DirectionalLight(0xffffff, 2.6);
  key.position.set(-4, 9, 8);
  scene.add(key);
  const fill = new THREE.DirectionalLight(0xc9e5ff, 1.2);
  fill.position.set(6, 5, -5);
  scene.add(fill);

  const rig = new THREE.Group();
  scene.add(rig);
  const metal = new THREE.MeshStandardMaterial({ color: 0x566471, metalness: 0.65, roughness: 0.34 });
  const darkMetal = new THREE.MeshStandardMaterial({ color: 0x202a35, metalness: 0.55, roughness: 0.45 });
  const silver = new THREE.MeshStandardMaterial({ color: 0xb9c5cd, metalness: 0.65, roughness: 0.28 });
  const fallbackTexture = makeScreenTexture();
  const fallbackScreen = new THREE.MeshBasicMaterial({ map: fallbackTexture });
  let videoTexture = null;
  let videoScreen = null;
  let movers = [];
  let signature = '';
  let active = false;
  let frame = 0;
  let homeCamera = null;
  let homeTarget = null;

  function setVideoMap(texture) {
    if (!videoScreen || videoScreen.map === texture) return;
    videoScreen.map = texture;
    videoScreen.needsUpdate = true;
  }

  video.addEventListener('emptied', () => setVideoMap(fallbackTexture));
  video.addEventListener('seeked', () => setVideoMap(videoTexture));
  video.addEventListener('play', () => setVideoMap(videoTexture));

  function box(parent, width, height, depth, x, y, z, material) {
    const mesh = new THREE.Mesh(new THREE.BoxGeometry(width, height, depth), material);
    mesh.position.set(x, y, z);
    parent.add(mesh);
    return mesh;
  }

  function clearRig() {
    rig.traverse((object) => {
      if (object.geometry) object.geometry.dispose();
    });
    rig.clear();
    movers = [];
  }

  function addScreen(parent, width, height, x, y, z, slice, count) {
    const geometry = new THREE.PlaneGeometry(width, height);
    if (videoScreen) {
      const uv = geometry.attributes.uv;
      for (let i = 0; i < uv.count; i += 1) {
        uv.setX(i, (slice + uv.getX(i)) / count);
      }
    }
    const face = new THREE.Mesh(geometry, videoScreen || fallbackScreen);
    face.position.set(x, y, z);
    parent.add(face);
  }

  function addPillar(parent, setup, pillar, height, width, slice, count) {
    const unit = new THREE.Group();
    parent.add(unit);
    box(unit, width, height, 0.025, width / 2, height / 2 + 0.18, 0, darkMetal);
    addScreen(unit, width, height, width / 2, height / 2 + 0.18, 0.013, slice, count);
    unit.userData.pillar = pillar;
    return unit;
  }

  function setRig(setup, tracks) {
    const next = JSON.stringify({
      product: setup.product, pillarCount: setup.pillarCount, pillarWidth: setup.pillarWidth,
      blockHeight: setup.blockHeight, blocksPerPillar: setup.blocksPerPillar,
      tracks, video: Boolean(video.currentSrc)
    });
    if (next === signature) return;
    signature = next;
    clearRig();
    if (video.currentSrc && !videoTexture) {
      videoTexture = new THREE.VideoTexture(video);
      videoTexture.colorSpace = THREE.SRGBColorSpace;
      videoScreen = new THREE.MeshBasicMaterial({ map: fallbackTexture, toneMapped: false });
    }

    const width = Math.max(0.12, Number(setup.pillarWidth) || 0.5);
    const height = Math.max(0.25, (Number(setup.blockHeight) || 0.5) * (Number(setup.blocksPerPillar) || 4));
    let minX = Infinity; let maxX = -Infinity;
    let minZ = Infinity; let maxZ = -Infinity;
    const include = (x, z) => {
      minX = Math.min(minX, x); maxX = Math.max(maxX, x);
      minZ = Math.min(minZ, z); maxZ = Math.max(maxZ, z);
    };

    if (String(setup.product).startsWith('matrix_')) {
      const columns = Math.max(1, Number(setup.pillarCount) || 1);
      const rows = Math.max(1, Number(setup.pillarsPerTrack) || 1);
      const gap = 0.04;
      for (let col = 0; col < columns; col += 1) {
        const track = tracks[col];
        for (let row = 0; row < rows; row += 1) {
          const index = col * rows + row;
          const holder = new THREE.Group();
          holder.position.set(col * (width + gap), row * height, 0);
          rig.add(holder);
          addPillar(holder, setup, index, height, width, col, columns);
          movers.push({ holder, home: holder.position.x, index, sign: 1 });
        }
        if (track) include(col * (width + gap), 0);
      }
      include(columns * (width + gap), 0.5);
    } else {
      tracks.forEach((track) => {
        const length = Math.max(0.5, Number(track.length) || Number(setup.trackLength) || 5);
        const angle = (Number(track.angle) || 0) * Math.PI / 180;
        const originX = Number(track.x) || 0;
        const originZ = -(Number(track.y) || 0);
        const rail = new THREE.Group();
        rail.position.set(originX, 0, originZ);
        rail.rotation.y = angle;
        rig.add(rail);
        box(rail, length + 0.16, 0.12, 0.22, length / 2, 0.10, 0, metal);
        box(rail, length + 0.16, 0.035, 0.075, length / 2, 0.18, 0.12, silver);
        box(rail, length + 0.16, 0.035, 0.075, length / 2, 0.18, -0.12, silver);
        const footCount = Math.max(2, Math.ceil(length / 1.3) + 1);
        for (let foot = 0; foot < footCount; foot += 1) {
          box(rail, 0.10, 0.045, 0.58, length * foot / (footCount - 1), 0.025, 0, darkMetal);
        }
        track.pillars.forEach((pillar, index) => {
          const home = Number(track.physicalHomes?.[index] ?? track.homeOffsets[index]) || 0;
          const holder = new THREE.Group();
          holder.position.x = home;
          rail.add(holder);
          addPillar(holder, setup, pillar, height, width, pillar, Math.max(1, setup.pillarCount));
          movers.push({ holder, home, index: pillar, sign: track.plusEnd === 'left' ? -1 : 1 });
        });
        include(originX, originZ);
        include(originX + length * Math.cos(angle), originZ - length * Math.sin(angle));
      });
    }

    if (!Number.isFinite(minX)) { minX = -1; maxX = 1; minZ = -1; maxZ = 1; }
    const sizeX = Math.max(1, maxX - minX);
    const sizeZ = Math.max(1, maxZ - minZ);
    const ground = new THREE.Mesh(
      new THREE.PlaneGeometry(sizeX + 3, sizeZ + 3),
      new THREE.MeshStandardMaterial({ color: 0xdce4e9, roughness: 1 })
    );
    ground.rotation.x = -Math.PI / 2;
    ground.position.set((minX + maxX) / 2, -0.018, (minZ + maxZ) / 2);
    rig.add(ground);
    const grid = new THREE.GridHelper(Math.max(sizeX, sizeZ) + 2, Math.min(24, Math.max(8, Math.ceil(Math.max(sizeX, sizeZ) * 2))), 0xb8c4ce, 0xcbd5dd);
    grid.position.set((minX + maxX) / 2, -0.008, (minZ + maxZ) / 2);
    rig.add(grid);

    const target = new THREE.Vector3((minX + maxX) / 2, height / 2, (minZ + maxZ) / 2);
    const aspect = Math.max(0.5, host.clientWidth / Math.max(1, host.clientHeight));
    const span = Math.max(height + 0.5, sizeZ + 0.8, (sizeX + width + 0.8) / aspect);
    const distance = span / (2 * Math.tan(THREE.MathUtils.degToRad(camera.fov / 2)));
    homeCamera = target.clone().add(new THREE.Vector3(distance * 0.30, distance * 0.38, distance));
    homeTarget = target;
    resetView();
    setPose(getPose());
  }

  function setPose(values) {
    movers.forEach(({ holder, home, index, sign }) => {
      holder.position.x = home + sign * (Number(values?.[index]) || 0);
    });
  }

  function resetView() {
    if (!homeCamera) return;
    camera.position.copy(homeCamera);
    orbit.target.copy(homeTarget);
    orbit.minDistance = Math.max(0.3, camera.position.distanceTo(homeTarget) * 0.18);
    orbit.maxDistance = camera.position.distanceTo(homeTarget) * 4;
    orbit.update();
  }

  function resize() {
    const width = host.clientWidth;
    const height = host.clientHeight;
    if (!width || !height) return;
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    renderer.setSize(width, height, false);
    if (!active) renderer.render(scene, camera);
  }

  function tick() {
    if (!active) return;
    frame = requestAnimationFrame(tick);
    setPose(getPose());
    orbit.update();
    renderer.render(scene, camera);
  }

  function setActive(next) {
    if (active === next) return;
    active = next;
    if (active) {
      resize();
      tick();
    } else {
      cancelAnimationFrame(frame);
    }
  }

  new ResizeObserver(resize).observe(host);
  return { setRig, setPose, setActive, resetView, canvas: renderer.domElement };
}

function makeScreenTexture() {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#e5f6fa';
  ctx.fillRect(0, 0, 256, 512);
  ctx.fillStyle = '#cceaf0';
  for (let y = 0; y < 512; y += 32) ctx.fillRect(0, y, 256, 1);
  ctx.fillStyle = '#087e9c';
  ctx.fillRect(0, 0, 256, 18);
  ctx.font = 'bold 35px Segoe UI, sans-serif';
  ctx.textAlign = 'center';
  ctx.fillText('SMCI', 128, 272);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

window.createRigPreview3D = createRigPreview3D;
