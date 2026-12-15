(function () {
  const $ = (id) => document.getElementById(id);

  const state = {
    setup: {
      name: 'New Show',
      product: '',
      pillarCount: 0,
      trackLength: 5,
      pillarWidth: 0.5,
      blockHeight: 0.5,
      blocksPerPillar: 4,
      videoWidth: 1920,
      videoHeight: 1080,
      trackCount: 0,
      pillarsPerTrack: 0,
      slaveOrder: 'rotation_first',
      defaultSpeed: 120000,
      trackStarts: [],
      placements: [],
      trackLayouts: []
    },
    positions: [
      { id: 'home_pos_M', name: 'Home', values: [] }
    ],
    steps: [],
    selectedPositionId: 'home_pos_M',
    selectedStepId: null,
    heldFrame: null,
    videoDuration: 0,
    videoTimestampText: '',
    videoObjectUrl: '',
    playStartedAt: 0,
    simStartWall: 0,
    selectedTrack: 0,
    selectedPillar: null,
    positionDrag: null,
    drag: null,
    captureDraft: null,
    simulationCalibration: null,
    calibrationError: 'Loading SMCI calibration...',
    timelineDragging: false,
    timelinePxPerSecond: 18,
    timelineZoomUserSet: false
  };

  const controls = {};
  let rigPreview3D = null;
  let timelineFrame = 0;
  let speedTimer = 0;
  const motionParamsCache = new Map();

  function init() {
    [
      'templateName', 'product', 'pillarCount', 'trackLength', 'pillarWidth',
      'blockHeight', 'blocksPerPillar', 'videoWidth', 'videoHeight',
      'trackCount', 'pillarsPerTrack', 'slaveOrder', 'defaultSpeed', 'trackStarts',
      'rigCanvas', 'previewCanvas', 'slaveTable', 'slaveSummary', 'geometrySummary',
      'positionName', 'positionValues', 'savePositionBtn', 'clearPositionBtn',
      'backPositionBtn', 'nextPositionBtn',
      'positionList', 'positionCount', 'positionValidation', 'positionValueGrid',
      'positionPreviewTracks', 'video', 'videoFile',
      'videoTime', 'timeline', 'timelineScroller', 'timelineRuler', 'timelineLane',
      'timelinePlayhead', 'showTimeline', 'timelinePlayPause', 'timelineAddStep',
      'timelineSpeed', 'timelineZoom', 'timelineStatus', 'showStepList', 'showStepCount',
      'captureDialog', 'capturePositions', 'captureFinishPositions', 'captureFinish',
      'captureEnd', 'captureStartLabel', 'captureTiming', 'captureError',
      'captureTimestampInput', 'captureTimestampList', 'captureTimestampError',
      'captureSubmit', 'captureCancel', 'captureClose', 'captureAddPosition',
      'stepStart', 'stepDelay', 'stepPosition', 'stepSpeed', 'stepOrder',
      'manualOrderWrap', 'manualOrder', 'heldFrame', 'saveStepBtn', 'deleteStepBtn',
      'stepList', 'stepCount', 'previewStatus', 'statusCount', 'statusText',
      'exportBtn', 'importBtn', 'importFile', 'productStart', 'setupControls',
      'addTrackBtn', 'removeTrackBtn', 'structureWorkbench', 'changeProductBtn',
      'selectedProductName', 'nextSetupBtn', 'screenSizeSummary',
      'maxDistanceInput', 'maxDistanceNote'
    ].forEach((id) => { controls[id] = $(id); });

    [
      'trackLeftBtn', 'trackRightBtn', 'trackUpBtn', 'trackDownBtn',
      'trackAngleValue', 'zeroNote'
    ].forEach((id) => { controls[id] = $(id); });

    ['templateName', 'product', 'pillarCount', 'trackLength', 'pillarWidth',
     'blockHeight', 'blocksPerPillar', 'videoWidth', 'videoHeight',
     'trackCount', 'pillarsPerTrack', 'slaveOrder', 'defaultSpeed'].forEach((id) => {
      controls[id].addEventListener('input', readSetupFromForm);
      controls[id].addEventListener('change', readSetupFromForm);
    });

    controls.savePositionBtn.addEventListener('click', savePositionFromForm);
    controls.clearPositionBtn.addEventListener('click', clearPositionForm);
    controls.backPositionBtn.addEventListener('click', () => setPanel('setupPanel'));
    controls.nextPositionBtn.addEventListener('click', () => setPanel('showPanel'));
    controls.positionValueGrid.addEventListener('input', (event) => {
      if (event.target && event.target.matches('input[data-value-index]')) {
        enforcePositionInputRange(event.target);
      }
      syncPositionValuesFromInputs();
    });
    controls.positionValueGrid.addEventListener('change', (event) => {
      if (event.target && event.target.matches('input[data-value-index]')) {
        event.target.value = fmt(Number(event.target.value) || 0);
        enforcePositionInputRange(event.target);
        syncPositionValuesFromInputs();
      }
    });
    controls.videoFile.addEventListener('change', videoPicked);
    controls.video.addEventListener('loadedmetadata', () => {
      state.videoDuration = controls.video.duration || 0;
      if (!state.timelineZoomUserSet) {
        state.timelinePxPerSecond = state.videoDuration <= 20 ? 80 : state.videoDuration <= 60 ? 48 : 18;
        controls.timelineZoom.value = String(state.timelinePxPerSecond);
      }
      renderAll();
    });
    controls.video.addEventListener('loadeddata', () => {
      if (controls.video.paused && controls.video.currentTime === 0 && state.videoDuration > 0) {
        controls.video.currentTime = Math.min(0.0001, state.videoDuration);
      }
    });
    controls.video.addEventListener('timeupdate', () => {
      renderVideoTime();
      updateTimelinePlayhead();
      renderPreview();
    });
    controls.video.addEventListener('play', () => {
      state.playStartedAt = controls.video.currentTime || 0;
      state.simStartWall = performance.now();
      updateTimelineTransport();
      animateTimeline();
    });
    controls.video.addEventListener('pause', () => {
      cancelAnimationFrame(timelineFrame);
      updateTimelineTransport();
      updateTimelinePlayhead();
    });
    controls.video.addEventListener('seeked', () => {
      updateTimelinePlayhead();
      renderPreview();
    });
    controls.timelinePlayPause.addEventListener('click', toggleTimelinePlayback);
    controls.timelineAddStep.addEventListener('click', openCaptureDialog);
    controls.timelineScroller.addEventListener('pointerdown', timelinePointerDown);
    controls.timelineScroller.addEventListener('pointermove', timelinePointerMove);
    controls.timelineScroller.addEventListener('pointerup', timelinePointerUp);
    controls.timelineScroller.addEventListener('pointercancel', timelinePointerUp);
    controls.timelineZoom.addEventListener('input', () => {
      state.timelinePxPerSecond = Number(controls.timelineZoom.value) || 18;
      state.timelineZoomUserSet = true;
      renderTimeline();
    });
    controls.timelineSpeed.addEventListener('input', () => {
      clearTimeout(speedTimer);
      speedTimer = setTimeout(commitTimelineSpeed, 250);
    });
    controls.timelineSpeed.addEventListener('change', commitTimelineSpeed);
    controls.captureClose.addEventListener('click', () => controls.captureDialog.close());
    controls.captureCancel.addEventListener('click', () => controls.captureDialog.close());
    controls.captureAddPosition.addEventListener('click', addCapturePosition);
    controls.captureFinish.addEventListener('change', captureFinishChanged);
    controls.captureEnd.addEventListener('input', validateCaptureDialog);
    controls.captureTimestampInput.addEventListener('input', () => {
      state.videoTimestampText = controls.captureTimestampInput.value;
      renderCaptureTimestamps(true);
      validateCaptureDialog();
    });
    controls.captureSubmit.addEventListener('click', createCapturedGroup);
    controls.captureDialog.addEventListener('close', () => { state.captureDraft = null; });
    window.addEventListener('resize', () => {
      if ($('showPanel').classList.contains('active')) renderTimeline();
    });
    controls.saveStepBtn.addEventListener('click', saveStepFromForm);
    controls.deleteStepBtn.addEventListener('click', deleteSelectedStep);
    controls.stepOrder.addEventListener('change', renderStepOrderMode);
    controls.exportBtn.addEventListener('click', exportJson);
    controls.importBtn.addEventListener('click', () => controls.importFile.click());
    controls.importFile.addEventListener('change', importJson);
    controls.rigCanvas.addEventListener('pointerdown', rigPointerDown);
    controls.rigCanvas.addEventListener('pointermove', rigPointerMove);
    controls.rigCanvas.addEventListener('pointerup', rigPointerUp);
    controls.rigCanvas.addEventListener('pointerleave', rigPointerUp);
    bindSmartSetupControls();

    if (window.createRigPreview3D) {
      rigPreview3D = window.createRigPreview3D({
        host: $('rig3dViewport'),
        video: controls.video,
        getPose: () => stepPositionAt(controls.video.currentTime || 0)
      });
      $('rig3dReset').addEventListener('click', () => rigPreview3D.resetView());
    } else {
      $('rig3dViewport').textContent = '3D view could not load.';
    }

    syncFormFromSetup();
    readSetupFromForm();
    loadSimulationCalibration();
  }

  async function loadSimulationCalibration() {
    try {
      const response = await fetch('/api/template-editor/simulation-calibration', { cache: 'no-store' });
      if (!response.ok) throw new Error('SMCI movement calibration is unavailable.');
      const calibration = await response.json();
      const samples = (calibration.movement_samples || []).map((sample) => ({
        ...sample,
        scale: solveMotionScale(Number(sample.distance), Number(sample.duration),
          Number(sample.velocity), Number(sample.accel), Number(sample.decel || sample.accel))
      })).filter((sample) => sample.scale > 0);
      const baseScale = solveMotionScale(Number(calibration.movement_distance),
        Number(calibration.movement_duration), Number(calibration.movement_velocity),
        Number(calibration.movement_accel), Number(calibration.movement_decel || calibration.movement_accel));
      if (!samples.length && !baseScale) throw new Error('SMCI movement calibration has no usable measurements.');
      state.simulationCalibration = {
        ...calibration,
        samples,
        baseScale
      };
      state.calibrationError = '';
      motionParamsCache.clear();
    } catch (error) {
      state.simulationCalibration = null;
      state.calibrationError = error.message || 'SMCI movement calibration is unavailable.';
    }
    renderAll();
  }

  function setPanel(panelId) {
    document.querySelectorAll('.panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === panelId);
    });
    document.body.classList.toggle('show-workspace', panelId === 'showPanel');
    renderAll();
    rigPreview3D?.setActive(panelId === 'showPanel');
    if (panelId !== 'showPanel') controls.video.pause();
  }

  function bindSmartSetupControls() {
    document.querySelectorAll('#productSegments button').forEach((button) => {
      button.addEventListener('click', () => {
        selectProduct(button.dataset.product);
      });
    });
    document.querySelectorAll('[data-product-choice]').forEach((button) => {
      button.addEventListener('click', () => {
        selectProduct(button.dataset.productChoice);
      });
    });

    document.querySelectorAll('.stepper').forEach((stepper) => {
      const target = stepper.dataset.target;
      const step = Number(stepper.dataset.step || 1);
      const min = Number(stepper.dataset.min || 0);
      stepper.querySelectorAll('button').forEach((button) => {
        button.addEventListener('click', () => {
          const delta = Number(button.dataset.delta || 0) * step;
          smartStep(target, delta, min);
        });
      });
    });

    controls.addTrackBtn.addEventListener('click', addStraightTrack);
    controls.changeProductBtn.addEventListener('click', showProductStart);
    controls.nextSetupBtn.addEventListener('click', () => setPanel('positionsPanel'));
    controls.maxDistanceInput.addEventListener('input', updateSelectedTrackMaxDistance);
    controls.maxDistanceInput.addEventListener('change', () => {
      clampSelectedTrackMaxDistance(true);
      renderAll();
    });
    controls.removeTrackBtn.addEventListener('click', () => {
      removeSelectedTrack();
    });

    [
      ['trackLeftBtn', -0.25, 0],
      ['trackRightBtn', 0.25, 0],
      ['trackUpBtn', 0, -0.25],
      ['trackDownBtn', 0, 0.25]
    ].forEach(([id, dx, dy]) => controls[id].addEventListener('click', () => nudgeSelectedTrack(dx, dy)));

    bindSegmentValue('zeroSegments', 'zero');
    bindSegmentValue('orderSegments', 'order');
  }

  function selectProduct(product) {
    controls.product.value = product || '';
    if (product === 'hmrs') controls.slaveOrder.value = 'rotation_first';
    if (String(product || '').startsWith('matrix_') && Number(controls.pillarCount.value) === 0) {
      controls.pillarCount.value = '4';
    }
    syncInput(controls.product);
  }

  function showProductStart() {
    controls.product.value = '';
    syncInput(controls.product);
  }

  function bindSegmentValue(id, key) {
    const root = $(id);
    if (!root) return;
    root.querySelectorAll('button').forEach((button) => {
      button.addEventListener('click', () => {
        root.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === button));
        root.dataset[key] = button.dataset[key] || button.dataset.direction || button.dataset.cable ||
          button.dataset.home || button.dataset.screenSide || button.dataset.order || '';
        if (key === 'zero') setSelectedTrackZero(root.dataset[key]);
        if (key === 'order') setSelectedTrackOrder(root.dataset[key]);
      });
    });
  }

  function smartStep(target, delta, min) {
    if (target === 'pillarWidth') {
      controls.pillarWidth.value = fmt(Math.max(min, Number(controls.pillarWidth.value || 0) + delta));
      syncInput(controls.pillarWidth);
      return;
    }
    if (target === 'blockHeight') {
      controls.blockHeight.value = fmt(Math.max(min, Number(controls.blockHeight.value || 0) + delta));
      syncInput(controls.blockHeight);
      return;
    }
    if (target === 'blocksPerPillar') {
      controls.blocksPerPillar.value = String(Math.max(min, Math.round(Number(controls.blocksPerPillar.value || 0) + delta)));
      syncInput(controls.blocksPerPillar);
      return;
    }
    if (target === 'trackLength') {
      const track = selectedTrackLayout();
      if (!track) return;
      track.length = Math.max(min, track.length + delta);
      controls.trackLength.value = fmt(track.length);
      state.setup.trackLength = track.length;
      resetTrackPillars(track.index);
      clampTrackMaxDistance(track.index);
      renderAll();
      return;
    }
    if (target === 'trackAngle') {
      const track = selectedTrackLayout();
      if (!track) return;
      track.angle = normalizeAngle(track.angle + delta);
      renderAll();
      return;
    }
    if (target === 'trackPillars') {
      const track = selectedTrackLayout();
      if (!track) return;
      changeTrackPillarCount(track.index, delta > 0 ? 1 : -1);
      return;
    }
    const valueEl = $(target + 'Value');
    const current = Number((valueEl && valueEl.dataset.value) || (target === 'screenHeight' ? 1 : 0.5));
    if (valueEl) {
      valueEl.dataset.value = String(Math.max(min, current + delta));
      valueEl.textContent = fmt(Number(valueEl.dataset.value)) + ' m';
    }
  }

  function autoFillFromVisibleTrackCount() {
    const tracks = Math.max(1, Number(controls.trackCount.value || 1));
    const pillars = Math.max(1, Number(controls.pillarCount.value || 1));
    controls.pillarsPerTrack.value = String(Math.ceil(pillars / tracks));
  }

  function syncInput(input) {
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function refreshSmartSetupControls() {
    const hasProduct = Boolean(state.setup.product);
    const title = $('showTitle');
    if (title) title.textContent = state.setup.name;
    controls.structureWorkbench.classList.toggle('product-pick', !hasProduct);
    controls.productStart.hidden = hasProduct;
    controls.rigCanvas.hidden = !hasProduct;
    controls.setupControls.hidden = !hasProduct;
    controls.addTrackBtn.disabled = !hasProduct;
    controls.removeTrackBtn.disabled = !hasProduct || !state.setup.trackLayouts.length;
    setActiveByData('productSegments', 'product', state.setup.product);
    setText('selectedProductName', productLabel(state.setup.product));
    setText('pillarWidthValue', fmt(state.setup.pillarWidth) + ' m');
    setText('screenSizeSummary', 'Pillar size ' + fmt(state.setup.pillarWidth) + ' m x ' +
      fmt(screenHeight()) + ' m');
    if (!hasProduct) {
      setText('slaveSummary', 'Select product');
      setText('selectedTrackName', 'No product selected');
      setText('travelSummary', 'Select product to start');
      setZeroNote('product');
      return;
    }
    const track = selectedTrackLayout();
    if (!track) {
      setText('trackLengthValue', '-');
      setText('trackAngleValue', '-');
      setText('trackPillarsValue', '0');
      setText('selectedTrackName', 'No track selected');
      setText('travelSummary', 'Add a track to start');
      controls.maxDistanceInput.value = '0';
      controls.maxDistanceInput.max = '0';
      controls.maxDistanceInput.disabled = true;
      setText('maxDistanceNote', 'Available 0 m');
      setZeroNote('none');
      return;
    }
    controls.maxDistanceInput.disabled = false;
    clampTrackMaxDistance(track.index);
    setText('trackLengthValue', fmt(track.length) + ' m');
    setText('trackAngleValue', fmt(track.angle) + ' deg');
    setText('trackPillarsValue', String(pillarsOnTrack(track.index).length));
    setText('selectedTrackName', 'Track ' + (track.index + 1));
    setActiveByData('zeroSegments', 'zero', track.zero || 'left');
    setActiveByData('orderSegments', 'order', track.order || 'forward');
    setZeroNote(track.zero || 'left');
    const travel = availableTrackTravel(track.index);
    const allowedMax = allowedTrackMaxDistance(track.index);
    setText('travelSummary', 'Free space ' + fmt(travel) + ' m');
    controls.maxDistanceInput.max = fmt(allowedMax);
    controls.maxDistanceInput.value = fmt(track.maxDistance);
    setText('maxDistanceNote', 'Allowed max ' + fmt(allowedMax) + ' m');
  }

  function setActiveByData(rootId, key, value) {
    const root = $(rootId);
    if (!root) return;
    root.querySelectorAll('button').forEach((button) => {
      button.classList.toggle('active', button.dataset[key] === value);
    });
  }

  function setText(id, text) {
    const el = $(id);
    if (el) el.textContent = text;
  }

  function fmt(value) {
    return Number(value).toFixed(2).replace(/\.?0+$/, '');
  }

  function productLabel(product) {
    if (product === 'hmrs_slider') return 'HMRS Slider';
    if (product === 'hmrs') return 'HMRS (Movement + Rotation)';
    if (String(product || '').startsWith('matrix_')) return 'Matrix';
    return 'No product selected';
  }

  function screenHeight() {
    return state.setup.blockHeight * state.setup.blocksPerPillar;
  }

  function addStraightTrack() {
    addTrackOfKind('straight');
  }

  function addTrackOfKind(kind) {
    if (!state.setup.product) return;
    const index = state.setup.trackLayouts.length;
    const angle = 0;
    const length = 5;
    state.setup.trackLayouts.push({
      index,
      x: 0.8,
      y: 1 + index * 1.1,
      length,
      angle,
      zero: 'left',
      plusEnd: 'right',
      maxDistance: 0,
      order: 'forward'
    });
    addPillarsToTrack(index, 4);
    state.setup.trackLayouts[index].maxDistance = allowedTrackMaxDistance(index);
    controls.trackCount.value = String(state.setup.trackLayouts.length);
    controls.trackLength.value = String(length);
    controls.pillarCount.value = String(state.setup.pillarCount);
    controls.pillarsPerTrack.value = String(Math.max(1, ...state.setup.trackLayouts.map((track) => pillarsOnTrack(track.index).length)));
    state.selectedTrack = index;
    readSetupFromForm();
  }

  function removeSelectedTrack() {
    const selected = selectedTrackLayout();
    if (!selected) return;
    const remove = selected.index;
    state.setup.trackLayouts = state.setup.trackLayouts.filter((track) => track.index !== remove)
      .map((track, index) => ({ ...track, index }));
    const kept = state.setup.placements
      .filter((placement) => placement.track !== remove)
      .map((placement) => ({
        ...placement,
        track: placement.track > remove ? placement.track - 1 : placement.track
      }));
    state.setup.placements = kept.map((placement, pillar) => ({ ...placement, pillar }));
    state.setup.pillarCount = state.setup.placements.length;
    state.selectedTrack = state.setup.trackLayouts.length ? Math.min(state.setup.trackLayouts.length - 1, state.selectedTrack || 0) : null;
    state.selectedPillar = null;
    controls.trackCount.value = String(state.setup.trackLayouts.length);
    controls.pillarCount.value = String(state.setup.pillarCount);
    controls.pillarsPerTrack.value = String(state.setup.trackLayouts.length ? Math.max(1, ...state.setup.trackLayouts.map((track) => pillarsOnTrack(track.index).length)) : 0);
    readSetupFromForm();
  }

  function nudgeSelectedTrack(dx, dy) {
    const track = selectedTrackLayout();
    if (!track) return;
    track.x += dx;
    track.y += dy;
    renderAll();
  }

  function selectedTrackLayout() {
    ensureTrackLayouts(false);
    if (!state.setup.trackLayouts.length) return null;
    const idx = clamp(Math.round(Number(state.selectedTrack) || 0), 0, state.setup.trackLayouts.length - 1);
    state.selectedTrack = idx;
    return state.setup.trackLayouts[idx];
  }

  function selectedTrackIndex() {
    const track = selectedTrackLayout();
    return track ? track.index : -1;
  }

  function setSelectedTrackZero(zero) {
    const track = selectedTrackLayout();
    if (!track) return;
    track.zero = zero || 'left';
    resetTrackPillars(track.index);
    clampTrackMaxDistance(track.index);
    renderAll();
  }

  function setSelectedTrackOrder(order) {
    const track = selectedTrackLayout();
    if (!track) return;
    track.order = order === 'reverse' ? 'reverse' : 'forward';
    resetTrackPillars(track.index);
    renderAll();
  }

  function resetSelectedTrackPillars() {
    const track = selectedTrackLayout();
    if (!track) return;
    resetTrackPillars(track.index);
    renderAll();
  }

  function resetTrackPillars(trackIndex) {
    const track = trackLayout(trackIndex);
    if (!track) return;
    const onTrack = pillarsOnTrack(trackIndex).sort((a, b) =>
      track.order === 'reverse' ? b.pillar - a.pillar : a.pillar - b.pillar);
    const count = onTrack.length;
    if (!count) return;
    const used = count * state.setup.pillarWidth;
    const start = track.zero === 'center'
      ? (track.length - used) / 2
      : (track.zero === 'right' ? track.length - used : 0);
    onTrack.forEach((placement, index) => {
      const target = state.setup.placements[placement.pillar];
      if (!target) return;
      target.home = clamp(start + index * state.setup.pillarWidth, 0, maxHome(trackIndex));
    });
  }

  function setZeroNote(zero) {
    const text = zero === 'none'
      ? 'Add a track, then choose where 0 sits on that track.'
      : zero === 'product'
      ? 'Select a product before adding tracks.'
      : zero === 'center'
      ? '0 is in the center. Left side is negative, right side is positive.'
      : (zero === 'right'
        ? '0 is at the right point. Moving left from 0 is negative.'
        : '0 is at the left point. Moving right from 0 is positive.');
    setText('zeroNote', text);
  }

  function normalizeAngle(value) {
    let v = Number(value) || 0;
    while (v > 180) v -= 360;
    while (v < -180) v += 360;
    return v;
  }

  function trackLayout(index) {
    ensureTrackLayouts(false);
    if (!state.setup.trackLayouts.length) return null;
    return state.setup.trackLayouts[clamp(index, 0, state.setup.trackLayouts.length - 1)];
  }

  function pillarsOnTrack(trackIndex) {
    ensurePlacements(false);
    return state.setup.placements.filter((p) => p && p.track === trackIndex);
  }

  function addPillarsToTrack(trackIndex, count) {
    const track = trackLayout(trackIndex) || state.setup.trackLayouts[trackIndex];
    const existing = pillarsOnTrack(trackIndex);
    const start = existing.length
      ? Math.min(maxHome(trackIndex), Math.max(...existing.map((p) => p.home)) + state.setup.pillarWidth)
      : 0;
    for (let i = 0; i < count; i += 1) {
      const pillar = state.setup.placements.length;
      state.setup.placements.push({
        pillar,
        track: trackIndex,
        home: clamp(start + i * state.setup.pillarWidth, 0, maxHome(trackIndex))
      });
    }
    state.setup.pillarCount = state.setup.placements.length;
  }

  function changeTrackPillarCount(trackIndex, delta) {
    if (delta > 0) {
      addPillarsToTrack(trackIndex, 1);
    } else {
      const onTrack = pillarsOnTrack(trackIndex);
      if (!onTrack.length) return;
      const removePillar = onTrack[onTrack.length - 1].pillar;
      state.setup.placements = state.setup.placements
        .filter((p) => p.pillar !== removePillar)
        .map((p, pillar) => ({ ...p, pillar }));
      state.setup.pillarCount = state.setup.placements.length;
      if (state.selectedPillar === removePillar) state.selectedPillar = null;
    }
    controls.pillarCount.value = String(state.setup.pillarCount);
    controls.pillarsPerTrack.value = String(state.setup.trackLayouts.length ? Math.max(1, ...state.setup.trackLayouts.map((track) => pillarsOnTrack(track.index).length)) : 0);
    clampTrackMaxDistance(trackIndex);
    normalizePositionLengths();
    renderAll();
  }

  function numberValue(id, fallback, min) {
    const n = Number(controls[id].value);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, n);
  }

  function readSetupFromForm() {
    const previousPillars = state.setup.pillarCount;
    const previousTracks = state.setup.trackCount;
    state.setup.name = controls.templateName.value.trim() || 'New Show';
    state.setup.product = controls.product.value;
    state.setup.pillarCount = Math.round(numberValue('pillarCount', 0, 0));
    state.setup.trackLength = numberValue('trackLength', 2, 0.1);
    state.setup.pillarWidth = numberValue('pillarWidth', 0.5, 0.01);
    state.setup.blockHeight = numberValue('blockHeight', 0.5, 0.01);
    state.setup.blocksPerPillar = Math.round(numberValue('blocksPerPillar', 4, 1));
    state.setup.videoWidth = Math.round(numberValue('videoWidth', 1920, 1));
    state.setup.videoHeight = Math.round(numberValue('videoHeight', 1080, 1));
    state.setup.trackCount = Math.round(numberValue('trackCount', 0, 0));
    state.setup.pillarsPerTrack = Math.round(numberValue('pillarsPerTrack', state.setup.pillarCount, 0));
    state.setup.slaveOrder = controls.slaveOrder.value;
    state.setup.defaultSpeed = Math.round(numberValue('defaultSpeed', 120000, 1));
    controls.stepSpeed.value = controls.stepSpeed.value || String(state.setup.defaultSpeed);
    controls.timelineSpeed.value = String(state.setup.defaultSpeed);

    if (isMatrix()) {
      state.setup.trackCount = state.setup.pillarCount;
      state.setup.pillarsPerTrack = matrixRows();
      controls.trackCount.value = String(state.setup.trackCount);
      controls.pillarsPerTrack.value = String(state.setup.pillarsPerTrack);
    }

    while (state.setup.trackStarts.length < state.setup.trackCount) {
      state.setup.trackStarts.push('center');
    }
    state.setup.trackStarts = state.setup.trackStarts.slice(0, state.setup.trackCount);

    ensureTrackLayouts(false);
    ensurePlacements(previousPillars !== state.setup.pillarCount || previousTracks !== state.setup.trackCount);
    normalizePositionLengths();
    renderAll();
  }

  function syncFormFromSetup() {
    controls.templateName.value = state.setup.name;
    controls.product.value = state.setup.product;
    controls.pillarCount.value = state.setup.pillarCount;
    controls.trackLength.value = state.setup.trackLength;
    controls.pillarWidth.value = state.setup.pillarWidth;
    controls.blockHeight.value = state.setup.blockHeight;
    controls.blocksPerPillar.value = state.setup.blocksPerPillar;
    controls.videoWidth.value = state.setup.videoWidth;
    controls.videoHeight.value = state.setup.videoHeight;
    controls.trackCount.value = state.setup.trackCount;
    controls.pillarsPerTrack.value = state.setup.pillarsPerTrack;
    controls.slaveOrder.value = state.setup.slaveOrder;
    controls.defaultSpeed.value = state.setup.defaultSpeed;
    controls.stepSpeed.value = state.setup.defaultSpeed;
    controls.timelineSpeed.value = state.setup.defaultSpeed;
  }

  function isHmrs() {
    return state.setup.product === 'hmrs';
  }

  function isSlider() {
    return state.setup.product === 'hmrs_slider';
  }

  function isMatrix() {
    return String(state.setup.product || '').startsWith('matrix_');
  }

  function matrixRows() {
    const match = String(state.setup.product || '').match(/matrix_(\d+)row/);
    return match ? Math.max(1, Number(match[1])) : 1;
  }

  function movementCount() {
    if (isMatrix()) return state.setup.pillarCount * matrixRows();
    return state.setup.pillarCount;
  }

  function totalSlaveCount() {
    if (isHmrs()) return state.setup.pillarCount * 2;
    return movementCount();
  }

  function movementSlaveForPillar(index) {
    if (!isHmrs()) return index;
    return index * 2 + (state.setup.slaveOrder === 'movement_first' ? 0 : 1);
  }

  function rotationSlaveForPillar(index) {
    if (!isHmrs()) return null;
    return index * 2 + (state.setup.slaveOrder === 'movement_first' ? 1 : 0);
  }

  function distributePlacements() {
    const placements = [];
    if (isMatrix()) return placements;
    ensureTrackLayouts(false);
    const count = state.setup.trackLayouts.length || state.setup.trackCount;
    if (count <= 0) return placements;
    const groups = Array.from({ length: count }, () => []);
    for (let pillar = 0; pillar < state.setup.pillarCount; pillar += 1) {
      const track = Math.min(
        count - 1,
        Math.floor(pillar * count / Math.max(1, state.setup.pillarCount))
      );
      groups[track].push(pillar);
    }
    groups.forEach((pillars, track) => {
      const used = pillars.length * state.setup.pillarWidth;
      const start = Math.max(0, (state.setup.trackLength - used) / 2);
      pillars.forEach((pillar, index) => {
        placements[pillar] = {
          pillar,
          track,
          home: clamp(start + index * state.setup.pillarWidth, 0, maxHome(track))
        };
      });
    });
    return placements;
  }

  function ensureTrackLayouts(reset) {
    if (isMatrix()) {
      state.setup.trackLayouts = [];
      return;
    }
    if (!Array.isArray(state.setup.trackLayouts)) {
      state.setup.trackLayouts = [];
    }
    if (reset) {
      const count = Math.max(0, Number(state.setup.trackCount) || 0);
      state.setup.trackLayouts = Array.from({ length: count }, (_, index) => ({
        index,
        x: 0.8,
        y: 1 + index * 1.05,
        length: state.setup.trackLength || 5,
        angle: index % 2 ? -12 : 0,
        zero: 'left',
        plusEnd: 'right',
        maxDistance: null,
        order: 'forward'
      }));
    }
    state.setup.trackLayouts = state.setup.trackLayouts.map((track, index) => ({
      index,
      x: Number.isFinite(Number(track.x)) ? Number(track.x) : 0.8,
      y: Number.isFinite(Number(track.y)) ? Number(track.y) : 1 + index * 1.05,
      length: Math.max(0.5, Number(track.length) || state.setup.trackLength || 5),
      angle: normalizeAngle(track.angle || 0),
      zero: ['left', 'center', 'right'].includes(track.zero) ? track.zero : 'left',
      plusEnd: track.plusEnd === 'left' || track.plus_end === 'left' ? 'left' : 'right',
      maxDistance: Number.isFinite(Number(track.maxDistance ?? track.max_distance_m))
        ? Math.max(0, Number(track.maxDistance ?? track.max_distance_m))
        : null,
      order: track.order === 'reverse' ? 'reverse' : 'forward'
    }));
    state.setup.trackCount = state.setup.trackLayouts.length;
    controls.trackCount.value = String(state.setup.trackCount);
  }

  function redistributeToTracksIfNeeded() {
    if (!state.setup.placements.length) {
      state.setup.placements = distributePlacements();
    }
  }

  function ensurePlacements(redistribute) {
    if (isMatrix()) {
      state.setup.placements = [];
      return;
    }
    if (redistribute || !Array.isArray(state.setup.placements) ||
        state.setup.placements.length !== state.setup.pillarCount) {
      state.setup.placements = distributePlacements();
      return;
    }
    state.setup.placements = state.setup.placements.map((placement, pillar) => ({
      pillar,
      track: clamp(Math.round(Number(placement && placement.track) || 0), 0, Math.max(0, state.setup.trackCount - 1)),
      home: clamp(Number(placement && placement.home) || 0, 0, maxHome(placement && placement.track))
    }));
  }

  function placementForPillar(pillar) {
    ensurePlacements(false);
    return state.setup.placements[pillar] || { pillar, track: 0, home: 0 };
  }

  function updatePlacement(pillar, patch) {
    ensurePlacements(false);
    const current = placementForPillar(pillar);
    if (!state.setup.trackCount) return;
    const nextTrack = clamp(Math.round(Number(patch.track ?? current.track) || 0), 0, Math.max(0, state.setup.trackCount - 1));
    state.setup.placements[pillar] = {
      pillar,
      track: nextTrack,
      home: clamp(Number(patch.home ?? current.home) || 0, 0, maxHome(nextTrack))
    };
    state.selectedPillar = pillar;
    state.selectedTrack = state.setup.placements[pillar].track;
    renderAll();
  }

  function maxHome(trackIndex) {
    const track = state.setup.trackLayouts && state.setup.trackLayouts[trackIndex || 0];
    const length = track ? track.length : state.setup.trackLength;
    return Math.max(0, length - state.setup.pillarWidth);
  }

  function availableTrackTravel(trackIndex) {
    const track = state.setup.trackLayouts && state.setup.trackLayouts[trackIndex || 0];
    if (!track) return 0;
    return Math.max(0, track.length - pillarsOnTrack(track.index).length * state.setup.pillarWidth);
  }

  function allowedTrackMaxDistance(trackIndex) {
    const track = state.setup.trackLayouts && state.setup.trackLayouts[trackIndex || 0];
    if (!track) return 0;
    const extents = trackMotionExtents(track);
    if (track.zero === 'center') return Math.min(extents.leftTravel, extents.rightTravel);
    if (track.zero === 'right') return extents.leftTravel;
    return extents.rightTravel;
  }

  function trackMotionExtents(track) {
    const homes = (track.physicalHomes && track.physicalHomes.length)
      ? track.physicalHomes
      : pillarsOnTrack(track.index).map((p) => p.home);
    if (!homes.length) return { leftEdge: 0, rightEdge: 0, leftTravel: 0, rightTravel: 0 };
    const leftEdge = Math.min(...homes);
    const rightEdge = Math.max(...homes.map((home) => home + state.setup.pillarWidth));
    return {
      leftEdge,
      rightEdge,
      leftTravel: Math.max(0, leftEdge),
      rightTravel: Math.max(0, track.length - rightEdge)
    };
  }

  function clampTrackMaxDistance(trackIndex) {
    const track = state.setup.trackLayouts && state.setup.trackLayouts[trackIndex || 0];
    if (!track) return 0;
    const allowed = allowedTrackMaxDistance(track.index);
    if (!Number.isFinite(Number(track.maxDistance))) track.maxDistance = allowed;
    track.maxDistance = clamp(Number(track.maxDistance) || 0, 0, allowed);
    return track.maxDistance;
  }

  function clampSelectedTrackMaxDistance(updateInput) {
    const track = selectedTrackLayout();
    if (!track) return;
    const value = clampTrackMaxDistance(track.index);
    if (updateInput) controls.maxDistanceInput.value = fmt(value);
  }

  function updateSelectedTrackMaxDistance() {
    const track = selectedTrackLayout();
    if (!track) return;
    const allowed = allowedTrackMaxDistance(track.index);
    track.maxDistance = clamp(Number(controls.maxDistanceInput.value) || 0, 0, allowed);
    controls.maxDistanceInput.value = fmt(track.maxDistance);
    renderAll();
  }

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function buildTracks() {
    const tracks = [];
    if (isMatrix()) {
      const rows = matrixRows();
      for (let col = 0; col < state.setup.pillarCount; col += 1) {
        const slaves = [];
        const homeOffsets = [];
        for (let row = 0; row < rows; row += 1) {
          slaves.push(col * rows + row);
          homeOffsets.push((rows - 1 - row) * state.setup.pillarWidth);
        }
        tracks.push({ index: col, start: 'center', slaves, pillars: slaves, homeOffsets });
      }
      return tracks;
    }

    ensureTrackLayouts(false);
    ensurePlacements(false);
    for (let t = 0; t < state.setup.trackLayouts.length; t += 1) {
      const layout = state.setup.trackLayouts[t];
      const slaves = [];
      const pillars = [];
      const homeOffsets = [];
      const physicalHomes = [];
      const zero = zeroCoordinate(layout);
      state.setup.placements
        .filter((placement) => placement && placement.track === t)
        .sort((a, b) => {
          return layout.order === 'reverse' ? b.pillar - a.pillar : a.pillar - b.pillar;
        })
        .forEach((placement) => {
        const pillar = placement.pillar;
        pillars.push(pillar);
        slaves.push(movementSlaveForPillar(pillar));
        homeOffsets.push(placement.home - zero);
        physicalHomes.push(placement.home);
      });
      tracks.push({
        index: t,
        start: 'custom',
        slaves,
        pillars,
        homeOffsets,
        physicalHomes,
        length: layout.length,
        angle: layout.angle,
        x: layout.x,
        y: layout.y,
        zero: layout.zero,
        plusEnd: layout.plusEnd || 'right',
        maxDistance: clampTrackMaxDistance(layout.index),
        order: layout.order || 'forward'
      });
    }
    return tracks;
  }

  function zeroCoordinate(track) {
    if (!track) return 0;
    if (track.zero === 'center') return track.length / 2;
    if (track.zero === 'right') return track.length;
    return 0;
  }

  function signedPositionValue(track, value) {
    return (track && track.plusEnd === 'left' ? -1 : 1) * (Number(value) || 0);
  }

  function flipTrackSign(trackIndex) {
    const track = trackLayout(trackIndex);
    if (!track) return;
    track.plusEnd = track.plusEnd === 'left' ? 'right' : 'left';
    renderAll();
  }

  function renderTrackStartControls() {
    controls.trackStarts.innerHTML = '';
    if (isMatrix()) return;
    const auto = button('Auto Arrange Pillars', () => {
      state.setup.placements = distributePlacements();
      renderAll();
    }, 'primary');
    const hint = document.createElement('div');
    hint.className = 'hint';
    hint.textContent = 'Auto arrange spreads pillars across tracks. Drag on the map or edit the table for custom placement.';
    controls.trackStarts.appendChild(auto);
    controls.trackStarts.appendChild(hint);
  }

  function normalizePositionLengths() {
    const n = movementCount();
    state.positions.forEach((pos) => {
      while (pos.values.length < n) pos.values.push(0);
      pos.values = pos.values.slice(0, n);
    });
    const home = state.positions.find((p) => p.id === 'home_pos_M');
    if (home) home.values = new Array(n).fill(0);
  }

  function parseValues(raw) {
    return String(raw || '')
      .split(/[,\s]+/)
      .map((v) => Number(v.trim()))
      .filter((v) => Number.isFinite(v));
  }

  function positionIssues(values) {
    const issues = [];
    if (!state.setup.product) return issues;
    const tracks = buildTracks();
    const n = movementCount();
    if (!Array.isArray(values) || values.length !== n) {
      issues.push('Expected ' + n + ' values.');
      return issues;
    }
    tracks.forEach((track) => {
      const placed = orderedTrackPositionItems(track, values);
      placed.forEach((item) => {
        const length = track.length || state.setup.trackLength;
        if (item.along < -0.0001 || item.along + state.setup.pillarWidth > length + 0.0001) {
          issues.push('Track ' + (track.index + 1) + ' ' + pillarLabel(item.pillar) + ' outside allowed distance.');
        }
      });
      for (let i = 1; i < placed.length; i += 1) {
        if (placed[i].along < placed[i - 1].along + state.setup.pillarWidth - 0.0001) {
          issues.push('Track ' + (track.index + 1) + ' ' + pillarLabel(placed[i].pillar) +
            ' cannot pass ' + pillarLabel(placed[i - 1].pillar) + '.');
          break;
        }
      }
    });
    return issues;
  }

  function orderedTrackPositionItems(track, values) {
    if (!track) return [];
    return track.pillars.map((pillar, i) => {
      const valueIndex = isHmrs() ? pillar : track.slaves[i];
      const value = values[valueIndex] || 0;
      const home = track.physicalHomes ? track.physicalHomes[i] : track.homeOffsets[i];
      return {
        pillar,
        valueIndex,
        home,
        along: home + signedPositionValue(track, value)
      };
    }).sort((a, b) => a.home - b.home);
  }

  function blockedPillarsForTrack(track, values) {
    const bad = new Set();
    const placed = orderedTrackPositionItems(track, values);
    for (let i = 1; i < placed.length; i += 1) {
      if (placed[i].along < placed[i - 1].along + state.setup.pillarWidth - 0.0001) {
        bad.add(placed[i - 1].pillar);
        bad.add(placed[i].pillar);
      }
    }
    return bad;
  }

  function pillarLabel(pillar) {
    return 'P' + (Number(pillar) + 1);
  }

  function allIssues() {
    const issues = [];
    if (!state.setup.product) return issues;
    if (!isMatrix() && state.setup.pillarsPerTrack * state.setup.pillarWidth > state.setup.trackLength) {
      issues.push('Auto fill count exceeds track length.');
    }
    if (!isMatrix()) {
      const tracks = buildTracks();
      tracks.forEach((track) => {
        if (!track.pillars.length) {
          issues.push('Track ' + (track.index + 1) + ' has no pillars.');
        }
      });
    }
    state.positions.forEach((pos) => {
      positionIssues(pos.values).forEach((issue) => issues.push(pos.name + ': ' + issue));
    });
    state.steps.forEach((step) => {
      if (!state.positions.some((pos) => pos.id === step.positionId)) {
        issues.push('Step at ' + formatTime(step.start) + ' has no position.');
      }
    });
    return issues;
  }

  function setPill(el, text, tone) {
    el.textContent = text;
    el.classList.remove('ok', 'warn', 'bad');
    if (tone) el.classList.add(tone);
  }

  function savePositionFromForm() {
    const values = positionFormValues();
    const n = movementCount();
    if (values.length !== n) {
      setPill(controls.positionValidation, 'Need ' + n + ' values', 'bad');
      return;
    }
    const issues = positionIssues(values);
    if (issues.length) {
      setPill(controls.positionValidation, issues[0], 'bad');
      controls.savePositionBtn.disabled = true;
      return;
    }
    const id = safeId(controls.positionName.value || 'Position');
    const existing = state.positions.find((p) => p.id === id);
    const next = { id, name: controls.positionName.value.trim() || 'Position', values };
    if (existing && existing.id !== 'home_pos_M') {
      Object.assign(existing, next);
    } else if (existing && existing.id === 'home_pos_M') {
      return;
    } else {
      state.positions.push(next);
    }
    state.selectedPositionId = id;
    renderAll();
  }

  function clearPositionForm() {
    controls.positionName.value = '';
    setPositionFormValues(new Array(movementCount()).fill(0));
    state.selectedPositionId = null;
    renderAll();
  }

  function safeId(name) {
    const base = String(name || 'position').trim().toLowerCase()
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '') || 'position';
    if (base === 'home_pos_m') return 'home_pos_M';
    return base;
  }

  function positionFormValues() {
    const inputs = [...controls.positionValueGrid.querySelectorAll('input[data-value-index]')];
    if (!inputs.length) return parseValues(controls.positionValues.value);
    return inputs
      .sort((a, b) => Number(a.dataset.valueIndex) - Number(b.dataset.valueIndex))
      .map((input) => Number(input.value) || 0);
  }

  function positionRangeForValueIndex(index) {
    if (isMatrix()) return { min: 0, max: 0 };
    const pillar = index;
    const placement = placementForPillar(pillar);
    const track = trackLayout(placement.track);
    if (!track) return { min: 0, max: 0 };
    const maxDistance = clampTrackMaxDistance(track.index);
    if ((track.zero || 'left') === 'center') {
      return { min: -maxDistance, max: maxDistance };
    }
    if (track.zero === 'right') {
      return track.plusEnd === 'left'
        ? { min: 0, max: maxDistance }
        : { min: -maxDistance, max: 0 };
    }
    return track.plusEnd === 'left'
      ? { min: -maxDistance, max: 0 }
      : { min: 0, max: maxDistance };
  }

  function positionRangeWithNeighbours(index, values) {
    const base = positionRangeForValueIndex(index);
    if (isMatrix() || !Array.isArray(values)) return base;
    const placement = placementForPillar(index);
    const track = trackLayout(placement.track);
    if (!track) return base;
    const builtTrack = buildTracks().find((candidate) => candidate.index === track.index);
    if (!builtTrack) return base;
    const ordered = orderedTrackPositionItems(builtTrack, values);
    const itemIndex = ordered.findIndex((item) => item.valueIndex === index);
    if (itemIndex < 0) return base;
    const item = ordered[itemIndex];
    const previous = ordered[itemIndex - 1];
    const next = ordered[itemIndex + 1];
    const length = builtTrack.length || state.setup.trackLength;
    let minAlong = 0;
    let maxAlong = Math.max(0, length - state.setup.pillarWidth);
    if (previous) minAlong = Math.max(minAlong, previous.along + state.setup.pillarWidth);
    if (next) maxAlong = Math.min(maxAlong, next.along - state.setup.pillarWidth);
    if (maxAlong < minAlong) {
      return { min: base.min, max: base.min };
    }
    const sign = builtTrack.plusEnd === 'left' ? -1 : 1;
    const a = (minAlong - item.home) / sign;
    const b = (maxAlong - item.home) / sign;
    return {
      min: Math.max(base.min, Math.min(a, b)),
      max: Math.min(base.max, Math.max(a, b))
    };
  }

  function enforcePositionInputRange(input, values) {
    const range = positionRangeWithNeighbours(Number(input.dataset.valueIndex), values || positionFormValues());
    input.min = fmt(range.min);
    input.max = fmt(range.max);
    const raw = Number(input.value);
    if (!Number.isFinite(raw)) return;
    const clamped = clamp(raw, range.min, range.max);
    if (clamped !== raw) input.value = fmt(clamped);
  }

  function refreshPositionInputRanges(enforce, values) {
    const currentValues = values || positionFormValues();
    controls.positionValueGrid.querySelectorAll('input[data-value-index]').forEach((input) => {
      const range = positionRangeWithNeighbours(Number(input.dataset.valueIndex), currentValues);
      input.min = fmt(range.min);
      input.max = fmt(range.max);
      input.title = 'Allowed ' + fmt(range.min) + ' m to ' + fmt(range.max) + ' m';
      const rangeEl = input.parentElement && input.parentElement.querySelector('.value-range');
      if (rangeEl) rangeEl.textContent = fmt(range.min) + ' to ' + fmt(range.max) + ' m';
      if (enforce !== false) enforcePositionInputRange(input, currentValues);
    });
  }

  function setPositionFormValues(values) {
    const next = Array.isArray(values) ? values : [];
    controls.positionValueGrid.querySelectorAll('input[data-value-index]').forEach((input) => {
      const idx = Number(input.dataset.valueIndex);
      input.value = fmt(Number(next[idx]) || 0);
    });
    syncPositionValuesFromInputs();
  }

  function syncPositionValuesFromInputs() {
    const values = positionFormValues();
    controls.positionValues.value = values.join(', ');
    refreshPositionInputRanges(false, values);
    if (state.positionDrag && state.positionDrag.canvas) {
      drawTrackPositionPreview(state.positionDrag.canvas, state.positionDrag.track, values);
    } else {
      renderPositionPreview(values);
    }
    const issues = positionIssues(values);
    setPill(controls.positionValidation, issues.length ? issues[0] : 'Validated', issues.length ? 'bad' : 'ok');
    controls.savePositionBtn.disabled = issues.length > 0 || values.length !== movementCount();
  }

  function editPosition(id) {
    const pos = state.positions.find((p) => p.id === id);
    if (!pos) return;
    state.selectedPositionId = id;
    controls.positionName.value = pos.name;
    setPositionFormValues(pos.values);
    setPanel('positionsPanel');
  }

  function removePosition(id) {
    if (id === 'home_pos_M') return;
    state.positions = state.positions.filter((p) => p.id !== id);
    state.steps = state.steps.filter((s) => s.positionId !== id);
    if (state.selectedPositionId === id) state.selectedPositionId = 'home_pos_M';
    renderAll();
  }

  function videoPicked() {
    const file = controls.videoFile.files && controls.videoFile.files[0];
    if (!file) return;
    $('showVideoName').textContent = file.name;
    $('showVideoName').title = file.name;
    if (state.videoObjectUrl) URL.revokeObjectURL(state.videoObjectUrl);
    state.videoObjectUrl = URL.createObjectURL(file);
    state.timelineZoomUserSet = false;
    controls.video.pause();
    controls.video.src = state.videoObjectUrl;
    controls.video.load();
  }

  function openCaptureDialog(captureId) {
    if (!state.videoDuration) {
      controls.timelineStatus.textContent = 'Choose a video before adding steps.';
      return;
    }
    if (!state.simulationCalibration) {
      controls.timelineStatus.textContent = state.calibrationError;
      return;
    }
    controls.video.pause();
    const existing = typeof captureId === 'string' ?
      state.steps.filter((step) => step.captureId === captureId) : [];
    const lastEnd = previousTimelineEnd();
    const start = existing.length ? Number(existing[0].captureStart) :
      (lastEnd == null ? Math.round(controls.video.currentTime * 2) / 2 : lastEnd);
    if (start >= state.videoDuration) {
      controls.timelineStatus.textContent = 'The previous step reaches the end of the video.';
      return;
    }
    const rowFromStep = (step) => ({
      sourceId: step.capturePositionSource === 'custom' ||
        (!step.capturePositionSource && step.positionId.endsWith('_' + step.captureId)) ?
        'custom' : step.positionId,
      values: [...positionById(step.positionId).values]
    });
    const rows = existing.map(rowFromStep);
    const draft = {
      editCaptureId: existing.length ? captureId : null,
      start,
      end: existing.length ? Number(existing[0].captureEnd) : Math.min(state.videoDuration, start + 2),
      startRow: rows[0] || { sourceId: '', values: [...stepPositionAt(start)] },
      middleRows: rows.slice(1, existing[existing.length - 1]?.captureRole === 'finish' ? -1 : undefined),
      finishRow: existing[existing.length - 1]?.captureRole === 'finish' ? rows[rows.length - 1] :
        { sourceId: 'home_pos_M', values: currentHome() },
      includeFinish: existing.length ? existing[existing.length - 1].captureRole === 'finish' : true
    };
    state.captureDraft = draft;
    $('captureTitle').textContent = existing.length ? 'Edit Video Step' : 'Add Step From Video';
    controls.captureStartLabel.textContent = 'Starts at ' + formatTime(start) +
      ' | speed ' + state.setup.defaultSpeed;
    controls.captureFinish.checked = draft.includeFinish;
    controls.captureEnd.value = draft.end.toFixed(2);
    controls.captureTimestampInput.value = state.videoTimestampText;
    renderCaptureTimestamps(!existing.length);
    renderCaptureFields();
    validateCaptureDialog();
    controls.captureDialog.showModal();
  }

  function parseTimestampValue(raw) {
    const value = String(raw).trim().replace(/s$/i, '');
    if (!/^\d+(?::[0-5]?\d){0,2}(?:\.\d+)?$/.test(value)) return NaN;
    const parts = value.split(':').map(Number);
    return parts.reduce((seconds, part) => seconds * 60 + part, 0);
  }

  function parseVideoTimestamps(raw, duration) {
    const entries = String(raw || '').split(/[\r\n,;]+/).map((part) => part.trim()).filter(Boolean);
    if (!entries.length) return { ranges: [], error: '' };
    const boundaries = [];
    const pairs = [];
    for (const entry of entries) {
      const match = entry.match(/^(.+?)\s*(?:->|[-–]|\bto\b)\s*(.+)$/i);
      const parts = match ? [match[1], match[2]] : [entry];
      const times = parts.map(parseTimestampValue);
      if (times.some((time) => !Number.isFinite(time))) {
        return { ranges: [], error: 'Use seconds, mm:ss, or hh:mm:ss; one timestamp or range per line.' };
      }
      if (duration > 0 && times.some((time) => time > duration + 0.001)) {
        return { ranges: [], error: 'A timestamp exceeds the video duration.' };
      }
      if (match) pairs.push({ start: times[0], end: times[1] });
      else boundaries.push(times[0]);
    }
    if (pairs.length && boundaries.length) {
      return { ranges: [], error: 'Use either timestamp boundaries or start-end ranges.' };
    }
    if (pairs.length) {
      pairs.sort((a, b) => a.start - b.start);
      if (pairs.some((range, index) => range.end <= range.start ||
          (index > 0 && range.start < pairs[index - 1].end - 0.001))) {
        return { ranges: [], error: 'Timestamp ranges must not overlap and must end after they start.' };
      }
      return { ranges: pairs, error: '' };
    }
    const marks = [...new Set([0, ...boundaries, ...(duration > 0 ? [duration] : [])])]
      .sort((a, b) => a - b);
    return { ranges: marks.slice(0, -1).map((start, index) => ({ start, end: marks[index + 1] })), error: '' };
  }

  function renderCaptureTimestamps(setEnd) {
    const draft = state.captureDraft;
    if (!draft) return;
    const result = parseVideoTimestamps(state.videoTimestampText, state.videoDuration);
    controls.captureTimestampError.textContent = result.error;
    controls.captureTimestampList.innerHTML = '';
    const active = result.ranges.find((range) => draft.start >= range.start - 0.001 &&
      draft.start < range.end - 0.001);
    result.ranges.forEach((range) => {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'capture-timestamp-row' + (range === active ? ' active' : '');
      row.textContent = formatTime(range.start) + ' - ' + formatTime(range.end);
      row.disabled = Boolean(state.steps.length || draft.editCaptureId);
      row.addEventListener('click', () => {
        draft.start = range.start;
        controls.captureStartLabel.textContent = 'Starts at ' + formatTime(draft.start) +
          ' | speed ' + state.setup.defaultSpeed;
        controls.captureEnd.value = range.end.toFixed(2);
        scrubTimeline(draft.start);
        renderCaptureTimestamps(false);
        validateCaptureDialog();
      });
      controls.captureTimestampList.appendChild(row);
    });
    if (setEnd && active && !result.error) controls.captureEnd.value = active.end.toFixed(2);
  }

  function captureFieldRow(title, target, onRemove) {
    const row = document.createElement('div');
    row.className = 'capture-position-row';
    const head = document.createElement('div');
    head.className = 'capture-position-head';
    const label = document.createElement('strong');
    label.textContent = title;
    head.appendChild(label);
    if (onRemove) head.appendChild(button('Remove', onRemove, 'danger'));
    row.appendChild(head);
    const sourceLabel = document.createElement('label');
    sourceLabel.className = 'capture-position-source';
    sourceLabel.textContent = 'Position Library';
    const select = document.createElement('select');
    const choices = [{ id: '', name: 'Select a saved position' },
      ...state.positions.map((position) => ({ id: position.id, name: position.name })),
      { id: 'custom', name: 'Custom' }];
    choices.forEach((choice) => {
      const option = document.createElement('option');
      option.value = choice.id;
      option.textContent = choice.name;
      select.appendChild(option);
    });
    select.value = target.sourceId;
    select.addEventListener('change', () => {
      const values = captureValues(target);
      target.sourceId = select.value;
      if (target.sourceId === 'custom' && values) target.values = [...values];
      renderCaptureFields();
      validateCaptureDialog();
    });
    sourceLabel.appendChild(select);
    row.appendChild(sourceLabel);
    if (target.sourceId !== 'custom') return row;
    const grid = document.createElement('div');
    grid.className = 'capture-position-grid';
    target.values.forEach((value, index) => {
      const field = document.createElement('label');
      field.textContent = 'P' + (index + 1);
      const input = document.createElement('input');
      input.type = 'number';
      input.step = '0.01';
      input.value = Number(value || 0).toFixed(2);
      const range = positionRangeForValueIndex(index);
      input.min = String(range.min);
      input.max = String(range.max);
      input.addEventListener('input', () => {
        target.values[index] = input.value === '' ? NaN : Number(input.value);
        validateCaptureDialog();
      });
      field.appendChild(input);
      grid.appendChild(field);
    });
    row.appendChild(grid);
    return row;
  }

  function renderCaptureFields() {
    const draft = state.captureDraft;
    if (!draft) return;
    controls.capturePositions.innerHTML = '';
    controls.capturePositions.appendChild(captureFieldRow('Start position', draft.startRow));
    draft.middleRows.forEach((target, index) => {
      controls.capturePositions.appendChild(captureFieldRow('Position ' + (index + 2), target,
        () => {
          draft.middleRows.splice(index, 1);
          renderCaptureFields();
          validateCaptureDialog();
        }));
    });
    controls.captureFinishPositions.innerHTML = '';
    controls.captureFinishPositions.hidden = !draft.includeFinish;
    if (draft.includeFinish) {
      controls.captureFinishPositions.appendChild(captureFieldRow('Finish position', draft.finishRow));
    }
  }

  function addCapturePosition() {
    const draft = state.captureDraft;
    if (!draft) return;
    const previous = draft.middleRows.length ? draft.middleRows[draft.middleRows.length - 1] : draft.startRow;
    draft.middleRows.push({ sourceId: '', values: [...(captureValues(previous) || previous.values)] });
    renderCaptureFields();
    validateCaptureDialog();
  }

  function captureFinishChanged() {
    if (!state.captureDraft) return;
    state.captureDraft.includeFinish = controls.captureFinish.checked;
    renderCaptureFields();
    validateCaptureDialog();
  }

  function captureRows(draft) {
    return [draft.startRow, ...draft.middleRows, ...(draft.includeFinish ? [draft.finishRow] : [])];
  }

  function captureValues(row) {
    if (row.sourceId === 'custom') return row.values;
    return state.positions.find((position) => position.id === row.sourceId)?.values || null;
  }

  function captureTargets(draft) {
    return captureRows(draft).map(captureValues);
  }

  function captureDurations(draft) {
    let previous = stepPositionAt(draft.start);
    return captureTargets(draft).map((target) => {
      const duration = transitionDuration(previous, target, state.setup.defaultSpeed);
      previous = target;
      return duration;
    });
  }

  function validateCaptureDialog() {
    const draft = state.captureDraft;
    if (!draft) return false;
    const end = Number(controls.captureEnd.value);
    const hasEnd = controls.captureEnd.value !== '' && Number.isFinite(end);
    const targets = captureTargets(draft);
    let error = '';
    for (let index = 0; index < targets.length; index += 1) {
      const values = targets[index];
      const issue = !values ? 'Select a saved position or Custom.' :
        values.some((value) => !Number.isFinite(value)) ? 'Enter every pillar position.' :
        positionIssues(values)[0];
      if (issue) { error = 'Position ' + (index + 1) + ': ' + issue; break; }
    }
    const durations = error ? [] : captureDurations(draft);
    const required = durations.reduce((sum, duration) => sum + duration, 0);
    const available = hasEnd ? end - draft.start : 0;
    const nextStart = draft.editCaptureId ? Math.min(Infinity, ...state.steps
      .filter((step) => step.captureId !== draft.editCaptureId && step.start >= draft.start)
      .map((step) => step.start)) : Infinity;
    if (!error) error = parseVideoTimestamps(state.videoTimestampText, state.videoDuration).error;
    if (!error && !hasEnd) error = 'Enter an end time.';
    if (!error && !state.simulationCalibration) error = state.calibrationError;
    if (!error && available <= 0) error = 'End time must be after the start.';
    if (!error && end > state.videoDuration + 0.001) error = 'End time exceeds the video.';
    if (!error && end > nextStart + 0.001) error = 'End time overlaps the next step.';
    if (!error && required > available + 0.001) {
      error = 'Movement needs ' + required.toFixed(2) + 's but only ' + available.toFixed(2) + 's is available.';
    }
    const delay = Math.max(0, available - required);
    const receivers = draft.includeFinish ? targets.length - 1 : targets.length;
    controls.captureTiming.textContent = 'Minimum movement ' + required.toFixed(2) + 's (' +
      durations.map((duration) => duration.toFixed(2) + 's').join(' + ') + ') / video span ' +
      Math.max(0, available).toFixed(2) + 's | delay ' + delay.toFixed(2) + 's' +
      (receivers > 1 ? ' (' + (delay / receivers).toFixed(2) + 's per preceding step)' : '');
    controls.captureTiming.classList.toggle('invalid', Boolean(error));
    controls.captureError.textContent = error;
    controls.captureSubmit.disabled = Boolean(error);
    return !error;
  }

  function createCapturedGroup() {
    const draft = state.captureDraft;
    if (!draft || !validateCaptureDialog()) return;
    const next = commitCapturedGroup(draft, Number(controls.captureEnd.value));
    state.selectedStepId = next[0].id;
    controls.captureDialog.close();
    renderAll();
    scrubTimeline(draft.start);
  }

  function commitCapturedGroup(draft, end) {
    const captureId = draft.editCaptureId || 'capture_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7);
    const old = draft.editCaptureId ? state.steps.filter((step) => step.captureId === captureId) : [];
    const insertAt = old.length ? state.steps.indexOf(old[0]) : state.steps.length;
    const targets = captureRows(draft);
    const next = targets.map((target, index) => {
      const existing = old[index];
      const finish = draft.includeFinish && index === targets.length - 1;
      const name = finish ? 'Finish Step ' + (insertAt + index + 1) : 'Video Step ' + (insertAt + index + 1);
      let positionId = target.sourceId;
      if (target.sourceId === 'custom') {
        positionId = existing?.capturePositionSource === 'custom' ? existing.positionId :
          safeId(name) + '_' + captureId;
        const position = state.positions.find((item) => item.id === positionId);
        if (position) {
          position.values = [...target.values];
          position.name = name;
        } else {
          state.positions.push({ id: positionId, name, values: [...target.values] });
        }
      }
      return {
        id: existing?.id || 'step_' + captureId + '_' + index,
        name,
        start: draft.start,
        delay: 0,
        positionId,
        capturePositionSource: target.sourceId === 'custom' ? 'custom' : 'saved',
        speed: state.setup.defaultSpeed,
        order: 'dynamic',
        manualOrder: [],
        captureId,
        captureRole: index === 0 ? 'start' : finish ? 'finish' : 'middle',
        captureStart: draft.start,
        captureEnd: end
      };
    });
    state.steps.splice(insertAt, old.length, ...next);
    return next;
  }

  function saveStepFromForm() {
    if (!state.simulationCalibration) {
      controls.timelineStatus.textContent = state.calibrationError;
      return;
    }
    const positionId = controls.stepPosition.value;
    if (!positionId) return;
    const selected = state.steps.find((item) => item.id === state.selectedStepId);
    const step = {
      id: selected && !selected.captureId ? selected.id : 'step_' + Date.now(),
      start: Math.max(0, Number(controls.stepStart.value) || 0),
      delay: Math.max(0, Number(controls.stepDelay.value) || 0),
      positionId,
      speed: Math.max(1, Number(controls.stepSpeed.value) || state.setup.defaultSpeed),
      order: controls.stepOrder.value,
      manualOrder: parseManualOrder(controls.manualOrder.value)
    };
    const existing = state.steps.find((s) => s.id === step.id);
    if (existing) Object.assign(existing, step);
    else state.steps.push(step);
    state.steps.sort((a, b) => a.start - b.start);
    state.selectedStepId = step.id;
    renderAll();
  }

  function parseManualOrder(raw) {
    return String(raw || '')
      .split(/[,\s]+/)
      .map((v) => Number(v.trim()) - 1)
      .filter((v) => Number.isInteger(v) && v >= 0 && v < movementCount());
  }

  function selectStep(id) {
    const step = state.steps.find((s) => s.id === id);
    if (!step) return;
    state.selectedStepId = id;
    if (step.captureId) {
      openCaptureDialog(step.captureId);
      return;
    }
    controls.stepStart.value = step.start.toFixed(2);
    controls.stepDelay.value = step.delay;
    controls.stepPosition.value = step.positionId;
    controls.stepSpeed.value = step.speed;
    controls.stepOrder.value = step.order || 'dynamic';
    controls.manualOrder.value = (step.manualOrder || []).map((v) => v + 1).join(', ');
    controls.heldFrame.textContent = 'Editing ' + formatTime(step.start);
    renderStepOrderMode();
    setPanel('showPanel');
    $('manualStepDetails').open = true;
  }

  function deleteSelectedStep() {
    if (!state.selectedStepId) return;
    const selected = state.steps.find((step) => step.id === state.selectedStepId);
    state.steps = state.steps.filter((step) => selected?.captureId ?
      step.captureId !== selected.captureId : step.id !== state.selectedStepId);
    state.selectedStepId = null;
    renderAll();
  }

  function renderStepOrderMode() {
    controls.manualOrderWrap.hidden = controls.stepOrder.value !== 'define';
  }

  function stepPositionAt(time) {
    let values = currentHome();
    const sorted = [...state.steps].sort((a, b) => a.start - b.start);
    for (const step of sorted) {
      if (time < step.start) break;
      const elapsed = time - step.start;
      if (step.motionProfile && elapsed < step.moveDuration && time < step.end) {
        return poseAtMotionTime(step.motionProfile, elapsed);
      }
      values = step.toValues || positionById(step.positionId).values;
      if (time < step.end) return values;
    }
    return values;
  }

  function motionTime(distance, velocity, acceleration, deceleration, scale) {
    if (distance <= 0 || !scale) return 0;
    const v = velocity * scale;
    const a = acceleration * scale;
    const d = deceleration * scale;
    if (v <= 0 || a <= 0 || d <= 0) return 0;
    const accelTime = v / a;
    const decelTime = v / d;
    const accelDistance = 0.5 * a * accelTime * accelTime;
    const decelDistance = 0.5 * d * decelTime * decelTime;
    if (distance >= accelDistance + decelDistance) {
      return accelTime + decelTime + (distance - accelDistance - decelDistance) / v;
    }
    const peak = Math.sqrt(2 * distance * a * d / (a + d));
    return peak / a + peak / d;
  }

  function solveMotionScale(distance, duration, velocity, acceleration, deceleration) {
    if (distance <= 0 || duration <= 0 || velocity <= 0 || acceleration <= 0 || deceleration <= 0) return 0;
    let low = 0;
    let high = 1;
    while (motionTime(distance, velocity, acceleration, deceleration, high) > duration && high < 1e6) high *= 2;
    if (high >= 1e6) return 0;
    for (let index = 0; index < 40; index += 1) {
      const middle = (low + high) / 2;
      if (motionTime(distance, velocity, acceleration, deceleration, middle) > duration) low = middle;
      else high = middle;
    }
    return (low + high) / 2;
  }

  function motionParams(speed) {
    const calibration = state.simulationCalibration;
    if (!calibration) return null;
    const velocity = Number(speed || state.setup.defaultSpeed);
    if (motionParamsCache.has(velocity)) return motionParamsCache.get(velocity);
    const acceleration = velocity / 2;
    const deceleration = acceleration;
    const exact = calibration.samples.filter((sample) =>
      Math.abs(Number(sample.velocity) - velocity) < 1 &&
      Math.abs(Number(sample.accel) - acceleration) < 1 &&
      Math.abs(Number(sample.decel || sample.accel) - deceleration) < 1);
    const params = {
      velocity, acceleration, deceleration,
      samples: exact.length ? exact : calibration.samples,
      baseScale: calibration.baseScale,
      scaleCache: new Map()
    };
    motionParamsCache.set(velocity, params);
    return params;
  }

  function motionScale(distance, params) {
    const key = distance.toFixed(4);
    if (params.scaleCache.has(key)) return params.scaleCache.get(key);
    const sorted = params.samples.map((sample) => ({
      ...sample, diff: Math.abs(Number(sample.distance) - distance)
    })).sort((a, b) => a.diff - b.diff);
    const closeEnough = sorted[0] && sorted[0].diff <= Math.max(0.02, distance * 0.02);
    const chosen = closeEnough ? sorted.filter((sample) =>
      sample.diff <= sorted[0].diff + Math.max(0.001, distance * 0.001)) : sorted.slice(0, 3);
    const scales = chosen.map((sample) => sample.scale).filter((scale) => scale > 0).sort((a, b) => a - b);
    const middle = Math.floor(scales.length / 2);
    const scale = scales.length ? (scales.length % 2 ? scales[middle] :
      (scales[middle - 1] + scales[middle]) / 2) : params.baseScale;
    params.scaleCache.set(key, scale);
    return scale;
  }

  function motionOrder(from, to, step) {
    const count = Math.max(from.length, to.length);
    const defined = step?.order === 'define' ? (step.manualOrder || []) : [];
    if (defined.length) return [...new Set([...defined, ...Array.from({ length: count }, (_, i) => i)])]
      .filter((index) => Number.isInteger(index) && index >= 0 && index < count);
    const tracks = buildTracks();
    const queues = tracks.map((track) => {
      const moving = track.pillars.map((pillar, index) => ({
        index: pillar,
        along: Number(track.homeOffsets[index]) + (from[pillar] || 0),
        travel: (to[pillar] || 0) - (from[pillar] || 0)
      })).filter((item) => Math.abs(item.travel) > 0.0001);
      const positive = moving.filter((item) => item.travel > 0)
        .sort((a, b) => b.along - a.along || a.index - b.index);
      const negative = moving.filter((item) => item.travel < 0)
        .sort((a, b) => a.along - b.along || a.index - b.index);
      return positive.concat(negative).map((item) => item.index);
    });
    const order = [];
    for (let slot = 0; slot < Math.max(0, ...queues.map((queue) => queue.length)); slot += 1) {
      queues.forEach((queue) => { if (slot < queue.length) order.push(queue[slot]); });
    }
    for (let index = 0; index < count; index += 1) if (!order.includes(index)) order.push(index);
    return order;
  }

  function movementProfile(from, to, speed, step) {
    const params = motionParams(speed);
    const count = Math.max(from.length, to.length);
    const order = motionOrder(from, to, step);
    const offsets = new Array(count).fill(0);
    if (state.setup.product !== 'hmrs') {
      order.forEach((index, orderIndex) => { offsets[index] = orderIndex * 0.03; });
    }
    const scales = new Array(count).fill(0);
    const perSlave = new Array(count).fill(0);
    let total = 0;
    for (let index = 0; index < count; index += 1) {
      const distance = Math.abs((to[index] || 0) - (from[index] || 0));
      if (distance <= 0.0001 || !params) continue;
      scales[index] = motionScale(distance, params);
      perSlave[index] = motionTime(distance, params.velocity, params.acceleration,
        params.deceleration, scales[index]);
      total = Math.max(total, offsets[index] + perSlave[index]);
    }
    return {
      from: [...from], to: [...to], params, order, offsets, scales, perSlave,
      total: total > 0 ? Math.max(0.12, total) : 0
    };
  }

  function poseAtMotionTime(profile, elapsed) {
    return profile.to.map((target, index) => {
      const from = profile.from[index] || 0;
      const distance = Math.abs(target - from);
      const time = elapsed - profile.offsets[index];
      if (distance <= 0.0001 || time >= profile.perSlave[index]) return target;
      if (time <= 0 || !profile.params) return from;
      const params = profile.params;
      const scale = profile.scales[index];
      const velocity = params.velocity * scale;
      const acceleration = params.acceleration * scale;
      const deceleration = params.deceleration * scale;
      const accelTime = velocity / acceleration;
      const decelTime = velocity / deceleration;
      const accelDistance = 0.5 * acceleration * accelTime * accelTime;
      const decelDistance = 0.5 * deceleration * decelTime * decelTime;
      let moved;
      if (distance >= accelDistance + decelDistance) {
        const cruiseTime = (distance - accelDistance - decelDistance) / velocity;
        if (time <= accelTime) moved = 0.5 * acceleration * time * time;
        else if (time <= accelTime + cruiseTime) moved = accelDistance + velocity * (time - accelTime);
        else {
          const downTime = time - accelTime - cruiseTime;
          moved = accelDistance + velocity * cruiseTime + velocity * downTime -
            0.5 * deceleration * downTime * downTime;
        }
      } else {
        const peak = Math.sqrt(2 * distance * acceleration * deceleration /
          (acceleration + deceleration));
        const peakTime = peak / acceleration;
        const downTime = peak / deceleration;
        moved = time <= peakTime ? 0.5 * acceleration * time * time :
          distance - 0.5 * deceleration * Math.max(0, downTime - (time - peakTime)) ** 2;
      }
      return from + Math.sign(target - from) * Math.min(distance, Math.max(0, moved));
    });
  }

  function transitionDuration(from, to, speed, step) {
    return movementProfile(from, to, speed, step).total;
  }

  function recalculateCapturedGroups() {
    let previous = currentHome();
    for (let index = 0; index < state.steps.length; index += 1) {
      const step = state.steps[index];
      if (step.captureRole === 'start' && step.captureId) {
        const group = [step];
        while (index + group.length < state.steps.length &&
               state.steps[index + group.length].captureId === step.captureId) {
          group.push(state.steps[index + group.length]);
        }
        const start = Math.max(0, Number(step.captureStart) || 0);
        const end = Math.max(start, Number(step.captureEnd) || start);
        const durations = [];
        group.forEach((item) => {
          const target = positionById(item.positionId).values;
          item.motionProfile = movementProfile(previous, target, item.speed, item);
          item.moveDuration = item.motionProfile.total;
          item.toValues = [...target];
          durations.push(item.moveDuration);
          previous = target;
        });
        const required = durations.reduce((sum, duration) => sum + duration, 0);
        const span = end - start;
        const delay = Math.max(0, span - required);
        const shortfall = Math.max(0, required - span);
        const receivers = group[group.length - 1].captureRole === 'finish' ? group.length - 1 : group.length;
        const sharedDelay = receivers > 0 ? delay / receivers : 0;
        const visualScale = shortfall > 0 && required > 0 ? span / required : 1;
        let cursor = start;
        group.forEach((item, offset) => {
          item.start = cursor;
          item.delay = offset < receivers ? sharedDelay : 0;
          item.end = offset === group.length - 1 ? end :
            Math.min(end, cursor + durations[offset] * visualScale + item.delay);
          item.timelineWarning = shortfall > 0 ?
            'Captured ' + formatTime(span) + ' needs ' + formatTime(required) +
            ' at the current speed (short by ' + formatTime(shortfall) + ').' : '';
          cursor = item.end;
        });
        index += group.length - 1;
      } else {
        const target = positionById(step.positionId).values;
        step.motionProfile = movementProfile(previous, target, step.speed, step);
        step.moveDuration = step.motionProfile.total;
        step.toValues = [...target];
        step.end = step.start + step.moveDuration + step.delay;
        step.timelineWarning = '';
        previous = target;
      }
    }
  }

  function previousTimelineEnd() {
    recalculateCapturedGroups();
    return state.steps.length ? Math.max(...state.steps.map((step) => step.end || step.start)) : null;
  }

  function commitTimelineSpeed() {
    clearTimeout(speedTimer);
    const speed = Number(controls.timelineSpeed.value);
    if (!Number.isFinite(speed) || speed <= 0) {
      controls.timelineSpeed.value = String(state.setup.defaultSpeed);
      return;
    }
    state.setup.defaultSpeed = speed;
    controls.defaultSpeed.value = String(speed);
    controls.stepSpeed.value = String(speed);
    state.steps.forEach((step) => { step.speed = speed; });
    renderAll();
    if (state.captureDraft) validateCaptureDialog();
  }

  function updateTimelineTransport() {
    const paused = controls.video.paused;
    controls.timelinePlayPause.textContent = paused ? '\u25b6' : '\u275a\u275a';
    controls.timelinePlayPause.classList.toggle('playing', !paused);
    controls.timelinePlayPause.title = paused ? 'Play video' : 'Pause video';
    controls.timelinePlayPause.setAttribute('aria-label', controls.timelinePlayPause.title);
    controls.timelinePlayPause.disabled = !state.videoDuration;
  }

  function animateTimeline() {
    cancelAnimationFrame(timelineFrame);
    const tick = () => {
      updateTimelinePlayhead();
      renderVideoTime();
      if (!controls.video.paused) timelineFrame = requestAnimationFrame(tick);
    };
    tick();
  }

  function toggleTimelinePlayback() {
    if (!state.videoDuration) return;
    if (controls.video.paused) {
      controls.video.play().catch(() => {
        controls.timelineStatus.textContent = 'Video playback could not start.';
      });
    } else {
      controls.video.pause();
    }
  }

  function updateTimelinePlayhead() {
    const pixelsPerSecond = Number(controls.timeline.dataset.pixelsPerSecond) || 0;
    if (!pixelsPerSecond) return;
    const x = Math.min(state.videoDuration, controls.video.currentTime || 0) * pixelsPerSecond;
    controls.timelinePlayhead.style.left = x + 'px';
    if (!state.timelineDragging && !controls.video.paused) {
      const scroller = controls.timelineScroller;
      if (x > scroller.scrollLeft + scroller.clientWidth - 42 || x < scroller.scrollLeft) {
        scroller.scrollLeft = Math.max(0, x - scroller.clientWidth * 0.7);
      }
    }
  }

  function timelinePointerTime(event) {
    const rect = controls.timeline.getBoundingClientRect();
    const pixelsPerSecond = Number(controls.timeline.dataset.pixelsPerSecond) || 1;
    return (event.clientX - rect.left) / pixelsPerSecond;
  }

  function scrubTimeline(time) {
    if (!state.videoDuration) return;
    const clamped = Math.min(Math.floor(state.videoDuration * 2) / 2,
      Math.max(0, Math.round(Number(time) * 2) / 2));
    if (Math.abs(controls.video.currentTime - clamped) > 0.001) controls.video.currentTime = clamped;
    rigPreview3D?.setPose(stepPositionAt(clamped));
    updateTimelinePlayhead();
    renderVideoTime();
  }

  function timelinePointerDown(event) {
    if (event.button !== 0 || !state.videoDuration) return;
    controls.video.pause();
    state.timelineDragging = true;
    controls.timelineScroller.setPointerCapture(event.pointerId);
    scrubTimeline(timelinePointerTime(event));
  }

  function timelinePointerMove(event) {
    if (state.timelineDragging) scrubTimeline(timelinePointerTime(event));
  }

  function timelinePointerUp(event) {
    if (!state.timelineDragging) return;
    state.timelineDragging = false;
    if (controls.timelineScroller.hasPointerCapture(event.pointerId)) {
      controls.timelineScroller.releasePointerCapture(event.pointerId);
    }
  }

  function currentHome() {
    return new Array(movementCount()).fill(0);
  }

  function positionById(id) {
    return state.positions.find((p) => p.id === id) || state.positions[0];
  }

  function renderAll() {
    recalculateCapturedGroups();
    renderTrackStartControls();
    renderSetup();
    renderPositions();
    renderStepSelect();
    renderTimeline();
    renderSteps();
    renderVideoTime();
    renderPreview();
    syncRig3D();
    renderStatus();
    renderStepOrderMode();
    refreshSmartSetupControls();
  }

  function renderSetup() {
    const hmrsRows = document.querySelectorAll('.hmrs-only');
    hmrsRows.forEach((row) => row.hidden = !isHmrs());
    controls.slaveSummary.textContent = state.setup.product ? totalSlaveCount() + ' slaves' : 'Select product';

    const issues = allIssues();
    if (!state.setup.product) {
      setPill(controls.geometrySummary, 'Select product', 'warn');
    } else if (!isMatrix() && !state.setup.trackLayouts.length) {
      setPill(controls.geometrySummary, 'Add a track', 'warn');
    } else {
      setPill(controls.geometrySummary, issues.length ? issues.length + ' issue(s)' :
        (isMatrix() ? state.setup.pillarCount + ' columns' : 'Track safe'),
              issues.length ? 'bad' : 'ok');
    }
    renderSlaveTable();
    drawRig(controls.rigCanvas, null, false);
  }

  function renderSlaveTable() {
    controls.slaveTable.innerHTML = '';
    if (isMatrix()) return;
    buildTracks().forEach((track) => {
      track.pillars.forEach((pillar, i) => {
        const row = document.createElement('tr');
        if (state.selectedPillar === pillar) row.className = 'selected-row';
        const trackSelect = document.createElement('select');
        for (let t = 0; t < state.setup.trackCount; t += 1) {
          const opt = document.createElement('option');
          opt.value = String(t);
          opt.textContent = 'Track ' + (t + 1);
          opt.selected = t === track.index;
          trackSelect.appendChild(opt);
        }
        trackSelect.addEventListener('change', () => {
          updatePlacement(pillar, { track: Number(trackSelect.value) });
        });

        const homeInput = document.createElement('input');
        homeInput.type = 'number';
        homeInput.min = '0';
        homeInput.step = '0.01';
        homeInput.max = String(maxHome(track.index));
        homeInput.value = track.physicalHomes[i].toFixed(2);
        homeInput.addEventListener('change', () => {
          updatePlacement(pillar, { home: Number(homeInput.value) });
        });

        const cells = [
          String(pillar + 1),
          trackSelect,
          String(movementSlaveForPillar(pillar)),
          rotationSlaveForPillar(pillar) == null ? '-' : String(rotationSlaveForPillar(pillar)),
          homeInput
        ];
        cells.forEach((value) => {
          const td = document.createElement('td');
          if (value instanceof HTMLElement) td.appendChild(value);
          else td.textContent = value;
          row.appendChild(td);
        });
        row.addEventListener('click', () => {
          state.selectedPillar = pillar;
          renderAll();
        });
        controls.slaveTable.appendChild(row);
      });
    });
  }

  function renderPositions() {
    renderPositionInputs();
    const currentValues = positionFormValues();
    renderSavedPositions();
    const issues = positionIssues(currentValues);
    setPill(controls.positionValidation, issues.length ? issues[0] : 'Validated', issues.length ? 'bad' : 'ok');
    controls.savePositionBtn.disabled = issues.length > 0 || currentValues.length !== movementCount();
    renderPositionPreview(currentValues);
  }

  function renderSavedPositions() {
    controls.positionList.innerHTML = '';
    controls.positionCount.textContent = state.positions.length + ' saved';
    state.positions.forEach((pos) => {
      const card = document.createElement('div');
      card.className = 'item' + (state.selectedPositionId === pos.id ? ' selected' : '');
      const heading = document.createElement('h3');
      heading.textContent = pos.name;
      card.appendChild(heading);
      const values = document.createElement('p');
      values.textContent = pos.values.map((value, index) =>
        'P' + (index + 1) + ': ' + fmt(value) + 'm').join(' | ') || 'Home position';
      card.appendChild(values);
      if (pos.id !== 'home_pos_M') {
        const actions = document.createElement('div');
        actions.className = 'item-actions';
        actions.appendChild(button('Edit', () => editPosition(pos.id)));
        actions.appendChild(button('Delete', () => removePosition(pos.id), 'danger'));
        card.appendChild(actions);
      }
      controls.positionList.appendChild(card);
    });
  }

  function renderPositionInputs() {
    const n = movementCount();
    const existing = positionFormValues();
    if (controls.positionValueGrid.children.length === n) {
      refreshPositionInputRanges();
      controls.positionValues.value = existing.slice(0, n).join(', ');
      return;
    }
    controls.positionValueGrid.innerHTML = '';
    for (let i = 0; i < n; i += 1) {
      const label = document.createElement('label');
      label.className = 'slave-value-field';
      label.innerHTML = '<span>' + escapeHtml(positionValueLabel(i)) + '</span>';
      const input = document.createElement('input');
      input.type = 'number';
      input.step = '0.01';
      input.value = fmt(Number(existing[i]) || 0);
      input.dataset.valueIndex = String(i);
      label.appendChild(input);
      const range = document.createElement('em');
      range.className = 'value-range';
      label.appendChild(range);
      controls.positionValueGrid.appendChild(label);
    }
    refreshPositionInputRanges();
    syncPositionValuesFromInputs();
  }

  function positionValueLabel(index) {
    if (isHmrs()) return 'P' + (index + 1) + ' / M' + movementSlaveForPillar(index);
    return 'P' + (index + 1) + ' / M' + index;
  }

  function renderPositionPreview(values) {
    if (!controls.positionPreviewTracks) return;
    const tracks = buildTracks();
    controls.positionPreviewTracks.innerHTML = '';
    if (!tracks.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-preview';
      empty.textContent = 'Add tracks in Setup to preview positions.';
      controls.positionPreviewTracks.appendChild(empty);
      return;
    }
    const issues = positionIssues(values);
    tracks.forEach((track) => {
      const card = document.createElement('div');
      card.className = 'track-preview-card';
      const trackIssues = issues.filter((issue) => issue.indexOf('Track ' + (track.index + 1)) === 0);
      card.innerHTML =
        '<div class="track-preview-head"><h3>Track ' + (track.index + 1) + '</h3>' +
        '<span class="pill ' + (trackIssues.length ? 'bad' : 'ok') + '">' +
        (trackIssues[0] ? escapeHtml(trackIssues[0].replace('Track ' + (track.index + 1) + ' ', '')) : 'valid') +
        '</span></div>';
      const canvas = document.createElement('canvas');
      canvas.width = 1040;
      canvas.height = 300;
      card.appendChild(canvas);
      controls.positionPreviewTracks.appendChild(card);
      drawTrackPositionPreview(canvas, track, values);
      bindPositionPreviewDrag(canvas, track);
    });
  }

  function drawTrackPositionPreview(canvas, track, values) {
    const ctx = canvas.getContext('2d');
    const model = positionPreviewModel(canvas, track, values);
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = '#e5e7eb';
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = '#86efac';
    ctx.fillRect(model.pad, model.bottom - 10, w - model.pad * 2, 12);
    ctx.fillStyle = '#fde68a';
    ctx.fillRect(model.xFor(0), model.bottom - 10, Math.max(1, model.xFor(track.length) - model.xFor(0)), 12);

    model.guides.forEach((guide, index) => {
      drawPreviewGuide(
        ctx,
        model.xFor(guide.along),
        model.top - 44,
        model.bottom,
        guide.label,
        guide.color,
        guide.dash,
        guide.labelOffset || ((index % 2) * 18)
      );
    });

    model.placed.forEach((item) => {
      const x = model.xFor(item.along);
      const width = Math.max(10, state.setup.pillarWidth * model.scale);
      const bad = model.badPillars.has(item.pillar) ||
        item.along < -0.0001 || item.along + state.setup.pillarWidth > track.length + 0.0001;
      ctx.fillStyle = bad ? '#fecaca' : '#ef4444';
      ctx.strokeStyle = '#111827';
      ctx.lineWidth = 2;
      ctx.fillRect(x, model.top, width, model.bottom - model.top);
      ctx.strokeRect(x, model.top, width, model.bottom - model.top);
      ctx.fillStyle = '#374151';
      ctx.font = '700 14px Segoe UI, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('p' + (item.pillar + 1), x + width / 2, model.top - 10);
    });
  }

  function positionPreviewModel(canvas, track, values) {
    const w = canvas.width;
    const h = canvas.height;
    const guides = trackMovementGuides(track);
    const placed = track.pillars.map((pillar, i) => {
      const idx = isHmrs() ? pillar : track.slaves[i];
      const value = values[idx] || 0;
      const home = track.physicalHomes ? track.physicalHomes[i] : track.homeOffsets[i];
      return { pillar, along: home + signedPositionValue(track, value), valueIndex: idx };
    });
    const badPillars = blockedPillarsForTrack(track, values);
    const guidePoints = guides.map((guide) => guide.along);
    const minAlong = Math.min(0, zeroCoordinate(track), ...guidePoints, ...placed.map((p) => p.along), ...placed.map((p) => p.along + state.setup.pillarWidth));
    const maxAlong = Math.max(track.length || state.setup.trackLength, zeroCoordinate(track), ...guidePoints, ...placed.map((p) => p.along + state.setup.pillarWidth));
    const pad = 44;
    const top = 58;
    const bottom = h - 34;
    const range = Math.max(0.5, maxAlong - minAlong);
    const scale = (w - pad * 2) / range;
    const xFor = (metres) => pad + (metres - minAlong) * scale;
    return { w, h, track, placed, guides, badPillars, minAlong, maxAlong, pad, top, bottom, range, scale, xFor };
  }

  function bindPositionPreviewDrag(canvas, track) {
    canvas.onpointerdown = (event) => {
      const values = positionFormValues();
      const model = positionPreviewModel(canvas, track, values);
      const point = canvasPoint(event, canvas);
      const hit = model.placed.find((item) => {
        const x = model.xFor(item.along);
        const width = Math.max(10, state.setup.pillarWidth * model.scale);
        return point.x >= x && point.x <= x + width && point.y >= model.top && point.y <= model.bottom;
      });
      if (!hit) return;
      state.positionDrag = { canvas, track, valueIndex: hit.valueIndex };
      canvas.setPointerCapture(event.pointerId);
    };
    canvas.onpointermove = (event) => {
      if (!state.positionDrag || state.positionDrag.canvas !== canvas) return;
      dragPreviewPillar(event, canvas, track);
    };
    canvas.onpointerup = (event) => {
      if (!state.positionDrag || state.positionDrag.canvas !== canvas) return;
      state.positionDrag = null;
      try {
        canvas.releasePointerCapture(event.pointerId);
      } catch (e) {}
    };
    canvas.onpointerleave = canvas.onpointerup;
  }

  function dragPreviewPillar(event, canvas, track) {
    const values = positionFormValues();
    const model = positionPreviewModel(canvas, track, values);
    const point = canvasPoint(event, canvas);
    const along = model.minAlong + (point.x - model.pad) / model.scale;
    const valueIndex = state.positionDrag.valueIndex;
    const pillar = isHmrs() ? valueIndex : track.pillars[track.slaves.indexOf(valueIndex)];
    const placement = placementForPillar(pillar);
    const rawValue = along - placement.home;
    const signed = track.plusEnd === 'left' ? -rawValue : rawValue;
    const input = controls.positionValueGrid.querySelector('input[data-value-index="' + valueIndex + '"]');
    if (!input) return;
    const range = positionRangeWithNeighbours(valueIndex, values);
    input.value = fmt(clamp(signed, range.min, range.max));
    syncPositionValuesFromInputs();
  }

  function drawPreviewGuide(ctx, x, top, bottom, label, color, dash, labelOffset) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.setLineDash(dash || [6, 6]);
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(x, top);
    ctx.lineTo(x, bottom);
    ctx.stroke();
    ctx.fillStyle = color;
    ctx.font = '700 12px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    const labelX = clamp(x, 54, ctx.canvas.width - 54);
    const labelY = Math.max(14, top - 8 - (labelOffset || 0));
    ctx.strokeStyle = '#ffffff';
    ctx.lineWidth = 4;
    ctx.strokeText(label, labelX, labelY);
    ctx.fillText(label, labelX, labelY);
    ctx.restore();
  }

  function renderStepSelect() {
    const previous = controls.stepPosition.value;
    controls.stepPosition.innerHTML = '';
    state.positions.forEach((pos) => {
      const opt = document.createElement('option');
      opt.value = pos.id;
      opt.textContent = pos.name;
      controls.stepPosition.appendChild(opt);
    });
    controls.stepPosition.value = previous || state.selectedPositionId || 'home_pos_M';
  }

  function renderTimeline() {
    const total = state.videoDuration;
    controls.showTimeline.hidden = !total;
    if (!total) return;
    const width = Math.max(controls.timelineScroller.clientWidth, Math.ceil(total * state.timelinePxPerSecond));
    const pixelsPerSecond = width / total;
    controls.timeline.style.width = width + 'px';
    controls.timeline.dataset.pixelsPerSecond = String(pixelsPerSecond);
    const major = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600]
      .find((seconds) => seconds * pixelsPerSecond >= 125) || 600;
    const minor = major <= 2 ? 0.5 : major <= 10 ? 1 : major <= 30 ? 5 : major <= 120 ? 10 : 60;
    controls.timelineRuler.innerHTML = '';
    for (let time = 0; time <= total + 0.0001; time += minor) {
      const tick = document.createElement('span');
      const isMajor = Math.abs(time / major - Math.round(time / major)) < 0.001;
      tick.className = 'timeline-tick' + (isMajor ? ' major' : '');
      tick.style.left = (time * pixelsPerSecond) + 'px';
      if (isMajor) {
        const label = document.createElement('span');
        label.textContent = time < 60 ? time + 's' : Math.floor(time / 60) + ':' +
          String(Math.round(time % 60)).padStart(2, '0');
        tick.appendChild(label);
      }
      controls.timelineRuler.appendChild(tick);
    }
    controls.timelineLane.innerHTML = '';
    let uncovered = 0;
    const addVideoSpan = (start, end) => {
      if (end - start < 0.01) return;
      const span = document.createElement('div');
      const isHome = start < 0.01 && state.steps.length > 0;
      span.className = 'timeline-segment video-only' + (isHome ? ' home' : '');
      span.style.left = (start * pixelsPerSecond) + 'px';
      span.style.width = ((end - start) * pixelsPerSecond) + 'px';
      span.innerHTML = '<strong>' + (isHome ? 'Home' : 'Video') + '</strong><span>' +
        escapeHtml(formatTimelineDuration(start) + ' - ' + formatTimelineDuration(end)) + '</span>';
      controls.timelineLane.appendChild(span);
    };
    [...state.steps].sort((a, b) => a.start - b.start).forEach((step) => {
      if (step.start > uncovered) addVideoSpan(uncovered, Math.min(total, step.start));
      uncovered = Math.max(uncovered, Number(step.end) || step.start);
    });
    if (!state.steps.length) addVideoSpan(0, total);
    state.steps.forEach((step) => {
      const end = Number(step.end) || step.start + transitionDuration(currentHome(), positionById(step.positionId).values, step.speed) + step.delay;
      const block = document.createElement('button');
      const blockWidth = Math.max(4, (Math.min(total, end) - step.start) * pixelsPerSecond);
      block.type = 'button';
      block.className = 'timeline-segment' + (step.captureRole === 'finish' ? ' finish' : '') +
        (!step.captureId ? ' manual' : '') + (step.id === state.selectedStepId ? ' selected' : '') +
        (blockWidth < 86 ? ' compact' : '');
      block.style.left = (step.start * pixelsPerSecond) + 'px';
      block.style.width = blockWidth + 'px';
      block.title = (step.name || positionById(step.positionId).name) + ' ' +
        formatTimelineDuration(step.start) + ' - ' + formatTimelineDuration(end) +
        ' | Move ' + Number(step.moveDuration || 0).toFixed(2) + 's' +
        ' | Delay ' + Number(step.delay || 0).toFixed(2) + 's';
      block.innerHTML = '<strong>' + escapeHtml(step.name || positionById(step.positionId).name) + '</strong>' +
        '<span>' + escapeHtml(formatTimelineDuration(step.start) + ' - ' + formatTimelineDuration(end)) + '</span>';
      block.addEventListener('click', () => {
        state.selectedStepId = step.id;
        renderSteps();
      });
      controls.timelineLane.appendChild(block);
    });
    const warning = state.steps.find((step) => step.timelineWarning);
    controls.timelineStatus.textContent = state.calibrationError ||
      (warning ? warning.timelineWarning : 'Calibrated simulation');
    controls.timelineStatus.title = controls.timelineStatus.textContent;
    controls.timelineAddStep.disabled = !state.simulationCalibration;
    updateTimelinePlayhead();
    updateTimelineTransport();
  }

  function renderSteps() {
    controls.stepList.innerHTML = '';
    controls.stepCount.textContent = state.steps.length + ' step(s)';
    controls.showStepList.innerHTML = '';
    controls.showStepCount.textContent = String(state.steps.length);
    state.steps.forEach((step, idx) => {
      const pos = positionById(step.positionId);
      const card = document.createElement('div');
      card.className = 'item' + (state.selectedStepId === step.id ? ' selected' : '');
      card.innerHTML =
        '<div class="item-head"><h3>' + (idx + 1) + '. ' + escapeHtml(pos.name) + '</h3>' +
        '<span class="pill">' + escapeHtml(formatTime(step.start)) + '</span></div>' +
        '<p>Starts at video frame, moves to position, then waits ' + step.delay + 's.</p>' +
        '<p>Speed ' + step.speed + ', order ' + escapeHtml(step.order || 'dynamic') + '</p>';
      const actions = document.createElement('div');
      actions.className = 'item-actions';
      actions.appendChild(button('Edit', () => selectStep(step.id)));
      card.appendChild(actions);
      controls.stepList.appendChild(card);
      const item = document.createElement('div');
      item.className = 'show-step-item' + (step.id === state.selectedStepId ? ' selected' : '');
      const starts = step.motionProfile?.order
        .filter((index) => step.motionProfile.perSlave[index] > 0)
        .map((index) => 'P' + (index + 1) + ': ' +
          Math.round(step.motionProfile.offsets[index] * 1000) + 'ms').join(', ');
      item.innerHTML = '<strong>' + escapeHtml(step.name || pos.name) + '</strong><small>' +
        escapeHtml(formatTime(step.start) + ' - ' + formatTime(step.end || step.start)) +
        ' | Move ' + (state.simulationCalibration ? Number(step.moveDuration || 0).toFixed(2) + 's' : '--') +
        ' | Delay ' + Number(step.delay || 0).toFixed(2) + 's' +
        (step.timelineWarning ? ' | Timing warning' : '') + '</small>' +
        (starts ? '<small>Start offsets ' + escapeHtml(starts) + '</small>' : '');
      const itemActions = document.createElement('div');
      itemActions.className = 'show-step-actions';
      itemActions.appendChild(button('Go to', () => scrubTimeline(step.start)));
      itemActions.appendChild(button('Edit', () => selectStep(step.id)));
      itemActions.appendChild(button('Delete', () => {
        state.selectedStepId = step.id;
        deleteSelectedStep();
      }, 'danger'));
      item.appendChild(itemActions);
      controls.showStepList.appendChild(item);
    });
  }

  function renderVideoTime() {
    controls.videoTime.textContent = formatTimelineDuration(controls.video.currentTime || 0) + ' / ' +
      formatTimelineDuration(state.videoDuration);
  }

  function renderPreview() {
    const t = controls.video.currentTime || 0;
    const values = stepPositionAt(t);
    drawRig(controls.previewCanvas, values, true);
    rigPreview3D?.setPose(stepPositionAt(controls.video.currentTime || 0));
    setPill(controls.previewStatus, 'Preview ' + formatTime(t), 'ok');
  }

  function syncRig3D() {
    if (!rigPreview3D || !$('showPanel').classList.contains('active')) return;
    $('rig3dProduct').textContent = productLabel(state.setup.product);
    rigPreview3D.setRig(state.setup, buildTracks());
  }

  function renderStatus() {
    const issues = allIssues();
    controls.saveStepBtn.disabled = !state.simulationCalibration;
    setPill(controls.statusCount, issues.length ? issues.length + ' issue(s)' : '0 issues',
            issues.length ? 'bad' : 'ok');
    controls.statusText.textContent = issues[0] || 'Ready to export.';
  }

  function drawRig(canvas, values, animated) {
    const ctx = canvas.getContext('2d');
    const layout = rigLayout(canvas);
    const w = layout.w;
    const h = layout.h;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(0, 0, w, h);
    ctx.font = '14px Segoe UI, sans-serif';
    drawGrid(ctx, layout);

    layout.tracks.forEach((track) => {
      const start = trackPoint(layout, track, 0);
      const end = trackPoint(layout, track, track.length);
      const zero = trackPoint(layout, track, zeroCoordinate(track));
      ctx.strokeStyle = '#94a3b8';
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.moveTo(start.x, start.y);
      ctx.lineTo(end.x, end.y);
      ctx.stroke();
      ctx.fillStyle = state.selectedTrack === track.index ? '#4b84ee' : '#475569';
      ctx.fillText('Track ' + (track.index + 1), end.x + 12, end.y + 5);
      drawTrackSignMarks(ctx, layout, track);
      drawTrackDistanceTicks(ctx, layout, track);
      ctx.fillStyle = '#1f2a44';
      ctx.beginPath();
      ctx.arc(zero.x, zero.y, 14, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#fff';
      ctx.fillText('0', zero.x - 4, zero.y + 5);
      if (!track.pillars.length) {
        ctx.fillStyle = '#94a3b8';
        ctx.fillText('empty', start.x + 12, start.y - 12);
      }

      track.pillars.forEach((pillar, i) => {
        const idx = isHmrs() ? pillar : track.slaves[i];
        const value = values ? (values[idx] || 0) : 0;
        const along = (track.physicalHomes ? track.physicalHomes[i] : track.homeOffsets[i]) +
          signedPositionValue(track, value);
        const p0 = trackPoint(layout, track, along);
        const width = Math.max(18, state.setup.pillarWidth * layout.scale);
        const bad = along < -0.0001 || along + state.setup.pillarWidth > track.length + 0.0001;
        ctx.fillStyle = bad ? '#fecaca' : (animated ? '#bfdbfe' : '#dbeafe');
        ctx.strokeStyle = state.selectedPillar === pillar ? '#a16207' : (bad ? '#b91c1c' : '#155eef');
        ctx.lineWidth = state.selectedPillar === pillar ? 4 : 2;
        drawPillar(ctx, p0.x, p0.y, width, 50, track.angle);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = '#0f172a';
        ctx.fillText('P' + (pillar + 1), p0.x + 8, p0.y + 5);
        ctx.fillStyle = '#64748b';
        ctx.fillText('M' + movementSlaveForPillar(pillar), p0.x + 8, p0.y + 22);
      });

      drawEndpointHandle(ctx, start, state.selectedTrack === track.index);
      drawEndpointHandle(ctx, end, state.selectedTrack === track.index);
    });
  }

  function drawEndpointHandle(ctx, point, selected) {
    ctx.save();
    ctx.fillStyle = '#ffffff';
    ctx.strokeStyle = selected ? '#155eef' : '#64748b';
    ctx.lineWidth = selected ? 4 : 3;
    ctx.beginPath();
    ctx.arc(point.x, point.y, selected ? 12 : 9, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.restore();
  }

  function drawTrackSignMarks(ctx, layout, track) {
    const marks = signMarkPoints(layout, track);
    marks.forEach((mark) => {
      ctx.save();
      ctx.fillStyle = mark.label === '+' ? '#047857' : '#b91c1c';
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 3;
      ctx.font = '900 22px Segoe UI, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.strokeText(mark.label, mark.x, mark.y);
      ctx.fillText(mark.label, mark.x, mark.y);
      ctx.restore();
    });
  }

  function drawTrackDistanceTicks(ctx, layout, track) {
    const ticks = trackMovementGuides(track).filter((tick) => tick.kind !== 'home');
    const rad = (track.angle || 0) * Math.PI / 180;
    const nx = -Math.sin(rad);
    const ny = Math.cos(rad);
    ticks.forEach((tick, index) => {
      const p = trackPoint(layout, track, tick.along);
      const side = index % 2 === 0 ? -1 : 1;
      const x1 = p.x + nx * side * 10;
      const y1 = p.y + ny * side * 10;
      const x2 = p.x + nx * side * (tick.kind === 'available' ? 36 : 28);
      const y2 = p.y + ny * side * (tick.kind === 'available' ? 36 : 28);
      const tx = p.x + nx * side * (tick.kind === 'available' ? 50 : 42);
      const ty = p.y + ny * side * (tick.kind === 'available' ? 50 : 42);
      ctx.save();
      ctx.strokeStyle = tick.color;
      ctx.fillStyle = ctx.strokeStyle;
      ctx.lineWidth = tick.kind === 'available' ? 2 : 3;
      if (tick.dash) ctx.setLineDash(tick.dash);
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
      ctx.font = '900 13px Segoe UI, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 4;
      ctx.strokeText(tick.label, tx, ty);
      ctx.fillText(tick.label, tx, ty);
      ctx.restore();
    });
  }

  function trackDistanceTicks(track) {
    return trackMovementGuides(track).filter((guide) => guide.kind === 'max');
  }

  function trackMovementGuides(track) {
    const max = clampTrackMaxDistance(track.index);
    const extents = trackMotionExtents(track);
    const guides = [];
    const sign = track.plusEnd === 'left' ? -1 : 1;
    const valueFromShift = (physicalShift) => physicalShift / sign;
    const push = (kind, physicalShift, along, labelPrefix, color, dash, labelOffset) => {
      if (along < -0.0001 || along > track.length + 0.0001) return;
      const value = valueFromShift(physicalShift);
      guides.push({
        kind,
        value,
        along,
        label: labelPrefix ? labelPrefix + ' ' + signedMetres(value) : signedMetres(value),
        color,
        dash,
        labelOffset
      });
    };
    const pushHome = (along, offset) => {
      if (along < -0.0001 || along > track.length + 0.0001) return;
      guides.push({
        kind: 'home',
        value: 0,
        along,
        label: '0m',
        color: '#fca5a5',
        dash: [2, 8],
        labelOffset: offset || 0
      });
    };

    if (track.zero === 'center') {
      pushHome(extents.leftEdge, 0);
      pushHome(extents.rightEdge, 18);
      if (extents.leftTravel > 0) push('available', -extents.leftTravel, 0, 'end', '#ef4444', [6, 5], 34);
      if (extents.rightTravel > 0) push('available', extents.rightTravel, track.length, 'end', '#ef4444', [6, 5], 34);
      if (max > 0) {
        push('max', -max, extents.leftEdge - max, 'max', '#f59e0b', [4, 4], 0);
        push('max', max, extents.rightEdge + max, 'max', '#059669', [4, 4], 18);
      }
    } else if (track.zero === 'right') {
      pushHome(extents.leftEdge, 0);
      if (extents.leftTravel > 0) push('available', -extents.leftTravel, 0, 'end', '#ef4444', [6, 5], 34);
      if (max > 0) push('max', -max, extents.leftEdge - max, 'max', '#f59e0b', [4, 4], 0);
    } else {
      pushHome(extents.rightEdge, 0);
      if (extents.rightTravel > 0) push('available', extents.rightTravel, track.length, 'end', '#ef4444', [6, 5], 34);
      if (max > 0) push('max', max, extents.rightEdge + max, 'max', '#059669', [4, 4], 0);
    }
    return guides;
  }

  function signedMetres(value) {
    const n = Number(value) || 0;
    if (Math.abs(n) < 0.0001) return '0m';
    return (n > 0 ? '+' : '') + fmt(n) + 'm';
  }

  function signMarkPoints(layout, track) {
    const start = trackPoint(layout, track, 0);
    const end = trackPoint(layout, track, track.length);
    const rad = (track.angle || 0) * Math.PI / 180;
    const nx = -Math.sin(rad) * 28;
    const ny = Math.cos(rad) * -28;
    const leftLabel = track.plusEnd === 'left' ? '+' : '-';
    const rightLabel = track.plusEnd === 'left' ? '-' : '+';
    return [
      { track, end: 'left', label: leftLabel, x: start.x + nx, y: start.y + ny },
      { track, end: 'right', label: rightLabel, x: end.x + nx, y: end.y + ny }
    ];
  }

  function rigLayout(canvas) {
    const w = canvas.width;
    const h = canvas.height;
    const tracks = buildTracks();
    return {
      w,
      h,
      tracks,
      originX: 100,
      originY: 120,
      scale: 135
    };
  }

  function pillarRects(canvas) {
    const layout = rigLayout(canvas);
    const rects = [];
    layout.tracks.forEach((track) => {
      track.pillars.forEach((pillar, i) => {
        const along = track.physicalHomes[i];
        const p = trackPoint(layout, track, along);
        const width = Math.max(18, state.setup.pillarWidth * layout.scale);
        rects.push({ pillar, track: track.index, x: p.x - 10, y: p.y - 35, width: width + 20, height: 70 });
      });
    });
    return rects;
  }

  function trackHit(layout, point) {
    let best = null;
    layout.tracks.forEach((track) => {
      const local = screenToTrack(layout, track, point);
      const d = Math.abs(local.cross);
      if (local.along >= -0.2 && local.along <= track.length + 0.2 && d < 0.18 &&
          (!best || d < best.distance)) {
        best = { track, distance: d, local };
      }
    });
    return best;
  }

  function endpointHit(layout, point) {
    let best = null;
    layout.tracks.forEach((track) => {
      [['start', 0], ['end', track.length]].forEach(([endpoint, along]) => {
        const p = trackPoint(layout, track, along);
        const distance = Math.hypot(point.x - p.x, point.y - p.y);
        if (distance <= 20 && (!best || distance < best.distance)) {
          best = { track, endpoint, distance };
        }
      });
    });
    return best;
  }

  function signHit(layout, point) {
    let best = null;
    layout.tracks.forEach((track) => {
      signMarkPoints(layout, track).forEach((mark) => {
        const distance = Math.hypot(point.x - mark.x, point.y - mark.y);
        if (distance <= 22 && (!best || distance < best.distance)) {
          best = { track, distance };
        }
      });
    });
    return best;
  }

  function trackPoint(layout, track, along) {
    const rad = (track.angle || 0) * Math.PI / 180;
    return {
      x: layout.originX + track.x * layout.scale + Math.cos(rad) * along * layout.scale,
      y: layout.originY + track.y * layout.scale + Math.sin(rad) * along * layout.scale
    };
  }

  function screenToTrack(layout, track, point) {
    const rad = (track.angle || 0) * Math.PI / 180;
    const ox = layout.originX + track.x * layout.scale;
    const oy = layout.originY + track.y * layout.scale;
    const dx = (point.x - ox) / layout.scale;
    const dy = (point.y - oy) / layout.scale;
    return {
      along: dx * Math.cos(rad) + dy * Math.sin(rad),
      cross: -dx * Math.sin(rad) + dy * Math.cos(rad)
    };
  }

  function screenToMapPoint(layout, point) {
    return {
      x: (point.x - layout.originX) / layout.scale,
      y: (point.y - layout.originY) / layout.scale
    };
  }

  function trackMapEndpoints(track) {
    const rad = (track.angle || 0) * Math.PI / 180;
    return {
      start: { x: track.x, y: track.y },
      end: {
        x: track.x + Math.cos(rad) * track.length,
        y: track.y + Math.sin(rad) * track.length
      }
    };
  }

  function updateTrackEndpoint(trackIndex, endpoint, fixed, free) {
    const track = trackLayout(trackIndex);
    if (!track) return;
    const start = endpoint === 'start' ? free : fixed;
    const end = endpoint === 'start' ? fixed : free;
    const dx = end.x - start.x;
    const dy = end.y - start.y;
    const length = Math.hypot(dx, dy);
    if (length < 0.5) return;
    track.x = start.x;
    track.y = start.y;
    track.length = length;
    track.angle = normalizeAngle(Math.atan2(dy, dx) * 180 / Math.PI);
    state.setup.trackLength = track.length;
    controls.trackLength.value = fmt(track.length);
    clampTrackHomes(track.index);
    clampTrackMaxDistance(track.index);
    renderAll();
  }

  function clampTrackHomes(trackIndex) {
    state.setup.placements = state.setup.placements.map((placement) => {
      if (!placement || placement.track !== trackIndex) return placement;
      return { ...placement, home: clamp(placement.home, 0, maxHome(trackIndex)) };
    });
  }

  function drawPillar(ctx, x, y, width, height, angle) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate((angle || 0) * Math.PI / 180);
    roundRect(ctx, 0, -height / 2, width, height, 6);
    ctx.restore();
  }

  function drawGrid(ctx, layout) {
    ctx.strokeStyle = '#dce4f2';
    ctx.lineWidth = 1;
    const step = layout.scale * 0.5;
    for (let x = 0; x < layout.w; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, layout.h);
      ctx.stroke();
    }
    for (let y = 0; y < layout.h; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(layout.w, y);
      ctx.stroke();
    }
  }

  function canvasPoint(event, canvas) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: (event.clientX - rect.left) * (canvas.width / rect.width),
      y: (event.clientY - rect.top) * (canvas.height / rect.height)
    };
  }

  function rigPointerDown(event) {
    if (isMatrix()) return;
    const point = canvasPoint(event, controls.rigCanvas);
    const layout = rigLayout(controls.rigCanvas);
    const sign = signHit(layout, point);
    if (sign) {
      state.selectedTrack = sign.track.index;
      flipTrackSign(sign.track.index);
      return;
    }
    const endpoint = endpointHit(layout, point);
    if (endpoint) {
      const mapEnds = trackMapEndpoints(endpoint.track);
      state.selectedTrack = endpoint.track.index;
      state.selectedPillar = null;
      state.drag = {
        kind: 'endpoint',
        track: endpoint.track.index,
        endpoint: endpoint.endpoint,
        fixed: endpoint.endpoint === 'start' ? mapEnds.end : mapEnds.start
      };
      controls.rigCanvas.classList.add('is-dragging');
      controls.rigCanvas.setPointerCapture(event.pointerId);
      renderAll();
      return;
    }
    const trackHitResult = trackHit(layout, point);
    if (trackHitResult) {
      state.selectedTrack = trackHitResult.track.index;
      state.selectedPillar = null;
      state.drag = { kind: 'track', track: state.selectedTrack, start: point, x: trackHitResult.track.x, y: trackHitResult.track.y };
    } else {
      return;
    }
    controls.rigCanvas.classList.add('is-dragging');
    controls.rigCanvas.setPointerCapture(event.pointerId);
    renderAll();
  }

  function rigPointerMove(event) {
    if (!state.drag || isMatrix()) return;
    const layout = rigLayout(controls.rigCanvas);
    const point = canvasPoint(event, controls.rigCanvas);
    if (state.drag.kind === 'track') {
      const track = trackLayout(state.drag.track);
      track.x = state.drag.x + (point.x - state.drag.start.x) / layout.scale;
      track.y = state.drag.y + (point.y - state.drag.start.y) / layout.scale;
      renderAll();
      return;
    }
    if (state.drag.kind === 'endpoint') {
      updateTrackEndpoint(
        state.drag.track,
        state.drag.endpoint,
        state.drag.fixed,
        screenToMapPoint(layout, point)
      );
      return;
    }
  }

  function rigPointerUp(event) {
    if (!state.drag) return;
    state.drag = null;
    controls.rigCanvas.classList.remove('is-dragging');
    try {
      controls.rigCanvas.releasePointerCapture(event.pointerId);
    } catch (e) {}
  }

  function roundRect(ctx, x, y, width, height, radius) {
    ctx.beginPath();
    ctx.moveTo(x + radius, y);
    ctx.arcTo(x + width, y, x + width, y + height, radius);
    ctx.arcTo(x + width, y + height, x, y + height, radius);
    ctx.arcTo(x, y + height, x, y, radius);
    ctx.arcTo(x, y, x + width, y, radius);
    ctx.closePath();
  }

  function exportConfig() {
    const n = state.setup.pillarCount;
    const inverse = state.setup.slaveOrder === 'movement_first';
    const movementSlaves = Array.from({ length: movementCount() }, (_, i) => isHmrs() ? movementSlaveForPillar(i) : i);
    const rotationSlaves = isHmrs() ? Array.from({ length: n }, (_, i) => rotationSlaveForPillar(i)) : [];
    const names = [];
    if (isHmrs()) {
      for (let i = 0; i < n; i += 1) {
        names[rotationSlaveForPillar(i)] = 'Rotation ' + (i + 1);
        names[movementSlaveForPillar(i)] = 'Movement ' + (i + 1);
      }
    } else {
      movementSlaves.forEach((_, i) => { names[i] = 'Movement ' + (i + 1); });
    }

    const positions = {};
    state.positions.forEach((pos) => { positions[pos.id] = pos.values; });
    const steps = state.steps.map((step, idx) => {
      const orderList = (step.manualOrder || []).map((pillar) => isHmrs() ? movementSlaveForPillar(pillar) : pillar);
      return {
        name: step.name || 'Step ' + (idx + 1) + ' - ' + positionById(step.positionId).name,
        type: 'movement',
        position: step.positionId,
        delay: step.delay,
        video_start: step.start,
        video_end: step.captureId ? step.end : undefined,
        video_timeline: step.captureId ? {
          capture_id: step.captureId,
          role: step.captureRole,
          position_source: step.capturePositionSource || 'saved',
          capture_start_sec: step.captureStart,
          capture_end_sec: step.captureEnd
        } : undefined,
        move_order: step.order || 'dynamic',
        move_order_list: step.order === 'define' ? orderList : undefined,
        is_simultaneous: false,
        slave_delay_ms: 30
      };
    });

    if (!steps.some((s) => s.position === 'home_pos_M')) {
      steps.unshift({ name: 'Home All', type: 'home', position: 'home_pos_M', delay: 0, video_start: 0 });
    }

    const cfg = {
      speed: {
        movement_speed: {
          velocity: state.setup.defaultSpeed,
          acceleration: Math.round(state.setup.defaultSpeed / 2),
          deceleration: Math.round(state.setup.defaultSpeed / 2),
          csp_max_step: 100
        }
      },
      slaves: {
        count: totalSlaveCount(),
        names,
        movement_slaves: movementSlaves
      },
      move_order_geometry: {
        pillar_width_m: state.setup.pillarWidth,
        tracks: buildTracks().map((track) => ({
          slaves: track.slaves,
          home_offset_m: track.homeOffsets,
          position_sign: track.plusEnd === 'left' ? -1 : 1,
          plus_end: track.plusEnd || 'right'
        }))
      },
      positions,
      template: {
        name: state.setup.name,
        description: '',
        operation_mode: isHmrs() ? 'both' : 'movement',
        is_global: false,
        is_simultaneous: false,
        slave_delay_ms: 30,
        meta: {
          editor: 'license-template-editor/1',
          product: state.setup.product,
          pillar_count: state.setup.pillarCount,
          track_size_m: state.setup.trackLength,
          pillar_width_m: state.setup.pillarWidth,
          led_block_width_m: state.setup.pillarWidth,
          led_block_height_m: state.setup.blockHeight,
          blocks_per_pillar: state.setup.blocksPerPillar,
          screen_width_m: state.setup.pillarWidth,
          screen_height_m: screenHeight(),
          video_resolution: {
            width: state.setup.videoWidth,
            height: state.setup.videoHeight
          },
          video_timestamps: state.videoTimestampText || undefined,
          separate_tracks: state.setup.trackCount > 1,
          track_count: state.setup.trackCount,
          pillars_per_track: Math.max(1, ...buildTracks().map((track) => track.pillars.length)),
          start_positions: state.setup.trackStarts,
          placements: state.setup.placements.map((p) => ({ pillar: p.pillar, track: p.track, home_m: p.home })),
          track_layouts: state.setup.trackLayouts.map((track) => ({
            index: track.index,
            x_m: track.x,
            y_m: track.y,
            length_m: track.length,
            angle_deg: track.angle,
            zero: track.zero,
            plus_end: track.plusEnd || 'right',
            max_distance_m: track.maxDistance,
            order: track.order || 'forward'
          })),
          inverse_slave_order: inverse
        },
        steps
      }
    };
    if (isHmrs()) {
      cfg.speed.rotation_speed = {
        velocity: 4000,
        acceleration: 2000,
        deceleration: 2000,
        csp_max_step: 50
      };
      cfg.slaves.rotation_slaves = rotationSlaves;
    }
    return cfg;
  }

  function exportJson() {
    const cfg = exportConfig();
    const blob = new Blob([JSON.stringify(cfg, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = safeId(state.setup.name).replace(/_+$/g, '') + '.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function importJson() {
    const file = controls.importFile.files && controls.importFile.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        hydrateFromConfig(JSON.parse(String(reader.result || '{}')));
      } catch (err) {
        alert('Could not import template JSON.');
      }
    };
    reader.readAsText(file);
  }

  function hydrateFromConfig(cfg) {
    const meta = (cfg.template && cfg.template.meta) || {};
    const slaves = cfg.slaves || {};
    state.videoTimestampText = typeof meta.video_timestamps === 'string' ? meta.video_timestamps : '';
    state.setup.name = (cfg.template && cfg.template.name) || 'Imported Show';
    state.setup.product = meta.product || (slaves.rotation_slaves ? 'hmrs' : 'hmrs_slider');
    state.setup.pillarCount = Number(meta.pillar_count) || movementCountFromConfig(cfg);
    state.setup.trackLength = Number(meta.track_size_m) || 2;
    state.setup.pillarWidth = Number(meta.led_block_width_m || meta.pillar_width_m || meta.screen_width_m) || 0.5;
    state.setup.blockHeight = Number(meta.led_block_height_m || meta.block_height_m) || 0.5;
    state.setup.blocksPerPillar = Math.max(1, Math.round(Number(meta.blocks_per_pillar) ||
      (Number(meta.screen_height_m) ? Number(meta.screen_height_m) / state.setup.blockHeight : 4)));
    const videoResolution = meta.video_resolution || {};
    state.setup.videoWidth = Math.round(Number(videoResolution.width || meta.video_width) || 1920);
    state.setup.videoHeight = Math.round(Number(videoResolution.height || meta.video_height) || 1080);
    state.setup.trackCount = Number(meta.track_count) || ((cfg.move_order_geometry || {}).tracks || []).length || 1;
    state.setup.pillarsPerTrack = Number(meta.pillars_per_track) || Math.ceil(state.setup.pillarCount / state.setup.trackCount);
    state.setup.slaveOrder = meta.inverse_slave_order ? 'movement_first' : 'rotation_first';
    state.setup.defaultSpeed = Number(cfg.speed && cfg.speed.movement_speed && cfg.speed.movement_speed.velocity) || 120000;
    state.setup.trackStarts = Array.isArray(meta.start_positions) ? [...meta.start_positions] : new Array(state.setup.trackCount).fill('center');
    state.setup.trackLayouts = trackLayoutsFromMeta(meta);
    state.setup.placements = placementsFromConfig(cfg, meta);
    state.positions = Object.entries(cfg.positions || { home_pos_M: new Array(state.setup.pillarCount).fill(0) })
      .map(([id, values]) => ({ id, name: id === 'home_pos_M' ? 'Home' : id.replace(/_/g, ' '), values: Array.isArray(values) ? values : [] }));
    state.steps = ((cfg.template && cfg.template.steps) || [])
      .filter((step) => step.position && step.type !== 'home')
      .map((step, idx) => {
        const capture = step.video_timeline || {};
        return {
          id: 'step_import_' + idx,
          name: step.name || '',
          start: Number(step.video_start) || idx,
          delay: Number(step.delay) || 0,
          positionId: step.position,
          speed: state.setup.defaultSpeed,
          order: step.move_order || 'dynamic',
          manualOrder: [],
          captureId: capture.capture_id || '',
          captureRole: capture.role || '',
          capturePositionSource: capture.position_source ||
            (capture.capture_id && step.position.endsWith('_' + capture.capture_id) ? 'custom' : 'saved'),
          captureStart: Number(capture.capture_start_sec),
          captureEnd: Number(capture.capture_end_sec)
        };
      });
    syncFormFromSetup();
    normalizePositionLengths();
    renderAll();
  }

  function trackLayoutsFromMeta(meta) {
    if (!Array.isArray(meta.track_layouts) || !meta.track_layouts.length) return [];
    return meta.track_layouts.map((track, index) => ({
      index,
      x: Number(track.x_m) || 0.8,
      y: Number(track.y_m) || 1 + index * 1.05,
      length: Math.max(0.5, Number(track.length_m) || state.setup.trackLength || 5),
      angle: normalizeAngle(track.angle_deg || 0),
      zero: ['left', 'center', 'right'].includes(track.zero) ? track.zero : 'left',
      plusEnd: track.plus_end === 'left' || track.plusEnd === 'left' ? 'left' : 'right',
      maxDistance: Number.isFinite(Number(track.max_distance_m ?? track.maxDistance))
        ? Math.max(0, Number(track.max_distance_m ?? track.maxDistance))
        : null,
      order: track.order === 'reverse' ? 'reverse' : 'forward'
    }));
  }

  function placementsFromConfig(cfg, meta) {
    if (Array.isArray(meta.placements)) {
      return meta.placements.slice(0, state.setup.pillarCount).map((p, pillar) => ({
        pillar: Number.isInteger(p.pillar) ? p.pillar : pillar,
        track: clamp(Math.round(Number(p.track) || 0), 0, state.setup.trackCount - 1),
        home: clamp(Number(p.home_m ?? p.home) || 0, 0, maxHome())
      }));
    }
    const placements = [];
    const geometry = cfg.move_order_geometry || {};
    const tracks = Array.isArray(geometry.tracks) ? geometry.tracks : [];
    tracks.forEach((track, trackIndex) => {
      const slaves = Array.isArray(track.slaves) ? track.slaves : [];
      const homes = Array.isArray(track.home_offset_m) ? track.home_offset_m : [];
      slaves.forEach((slave, idx) => {
        const pillar = isHmrs() ? Math.floor(Number(slave) / 2) : Number(slave);
        if (!Number.isInteger(pillar) || pillar < 0 || pillar >= state.setup.pillarCount) return;
        placements[pillar] = {
          pillar,
          track: clamp(trackIndex, 0, state.setup.trackCount - 1),
          home: clamp(Number(homes[idx]) || 0, 0, maxHome())
        };
      });
    });
    if (placements.filter(Boolean).length === state.setup.pillarCount) return placements;
    return distributePlacements();
  }

  function movementCountFromConfig(cfg) {
    const ms = cfg.slaves && cfg.slaves.movement_slaves;
    return Array.isArray(ms) ? ms.length : 1;
  }

  function button(label, onClick, tone) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn' + (tone ? ' ' + tone : '');
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function formatTime(seconds) {
    const s = Math.max(0, Number(seconds) || 0);
    const m = Math.floor(s / 60);
    const r = s - m * 60;
    return String(m).padStart(2, '0') + ':' + r.toFixed(2).padStart(5, '0');
  }

  function formatTimelineDuration(seconds) {
    const value = Math.max(0, Number(seconds) || 0);
    if (value < 60) return value.toFixed(2) + 's';
    const minutes = Math.floor(value / 60);
    return minutes + 'm ' + (value - minutes * 60).toFixed(1).padStart(4, '0') + 's';
  }

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[ch]));
  }

  window.addEventListener('DOMContentLoaded', init);
}());
