(function () {
  "use strict";

  const panoElement = document.getElementById("pano");
  const statusEl = document.getElementById("status");
  const roundEl = document.getElementById("round");
  const guessButton = document.getElementById("guessButton");
  const mapStatusEl = document.getElementById("mapStatus");
  const guessToastEl = document.getElementById("guessToast");
  const completionModal = document.getElementById("completionModal");
  const flagValue = document.getElementById("flagValue");
  const mapPanel = document.getElementById("mapPanel");

  let selectedLatLng = null;
  let guessMarker = null;
  let state = null;
  let scenesById = {};
  let activeScene = null;
  let toastTimer = null;

  const map = L.map("map", {
    zoomControl: true,
    worldCopyJump: false
  }).setView([20, 0], 2);

  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 20,
    attribution: "&copy; OpenStreetMap contributors"
  }).addTo(map);

  map.on("click", (e) => {
    selectedLatLng = e.latlng;
    if (!guessMarker) {
      guessMarker = L.marker(selectedLatLng).addTo(map);
    } else {
      guessMarker.setLatLng(selectedLatLng);
    }
    mapStatusEl.textContent = `Selected: ${selectedLatLng.lat.toFixed(7)}, ${selectedLatLng.lng.toFixed(7)}`;
    updateGuessButtonState();
  });

  function invalidateMapSizeSoon() {
    // Ensure map tiles and click hitboxes stay correct after CSS resize animation.
    setTimeout(() => map.invalidateSize(), 200);
  }

  mapPanel.addEventListener("mouseenter", invalidateMapSizeSoon);
  mapPanel.addEventListener("mouseleave", invalidateMapSizeSoon);
  mapPanel.addEventListener("focusin", invalidateMapSizeSoon);
  mapPanel.addEventListener("focusout", invalidateMapSizeSoon);

  function setStatus(text) {
    statusEl.textContent = text;
  }

  function showToast(message) {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    guessToastEl.textContent = message;
    guessToastEl.className = "toast-visible";
    toastTimer = setTimeout(() => {
      guessToastEl.className = "toast-hidden";
      toastTimer = null;
    }, 1400);
  }

  function updateGuessButtonState() {
    if (!state || state.status !== "in_progress") {
      guessButton.disabled = true;
      return;
    }

    const blockedByCooldown = state.cooldown_remaining > 0;
    guessButton.disabled = blockedByCooldown || !selectedLatLng;

    if (blockedByCooldown) {
      mapStatusEl.textContent = `Rate limit active. Wait ${state.cooldown_remaining}s to submit again.`;
      return;
    }

    if (mapStatusEl.textContent.startsWith("Rate limit active.")) {
      if (selectedLatLng) {
        mapStatusEl.textContent = `Selected: ${selectedLatLng.lat.toFixed(7)}, ${selectedLatLng.lng.toFixed(7)}`;
      } else {
        mapStatusEl.textContent = "Click anywhere on the map to place your guess marker.";
      }
    }
  }

  function buildMarzipanoViewer() {
    const viewer = new Marzipano.Viewer(panoElement, {
      controls: {
        mouseViewMode: (window.APP_DATA && window.APP_DATA.settings && window.APP_DATA.settings.mouseViewMode) || "drag"
      }
    });

    scenesById = {};
    const appData = window.APP_DATA;
    if (!appData || !Array.isArray(appData.scenes)) {
      throw new Error("Marzipano APP_DATA is missing or invalid.");
    }

    for (const sceneData of appData.scenes) {
      const source = Marzipano.ImageUrlSource.fromString(
        `/assets/tiles/${sceneData.id}/{z}/{f}/{y}/{x}.jpg`,
        { cubeMapPreviewUrl: `/assets/tiles/${sceneData.id}/preview.jpg` }
      );
      const geometry = new Marzipano.CubeGeometry(sceneData.levels);
      const limiter = Marzipano.RectilinearView.limit.traditional(
        sceneData.faceSize,
        100 * Math.PI / 180,
        120 * Math.PI / 180
      );
      const view = new Marzipano.RectilinearView(sceneData.initialViewParameters, limiter);
      const scene = viewer.createScene({
        source: source,
        geometry: geometry,
        view: view,
        pinFirstLevel: true
      });

      scenesById[sceneData.id] = { sceneData, scene, view };
    }
  }

  function switchToScene(sceneId) {
    const entry = scenesById[sceneId];
    if (!entry) {
      setStatus("Error: scene not found in Marzipano export.");
      return;
    }
    entry.view.setParameters(entry.sceneData.initialViewParameters);
    entry.scene.switchTo();
    activeScene = sceneId;
  }

  function renderState() {
    if (!state) {
      return;
    }

    if (state.status === "complete") {
      roundEl.textContent = "All rounds solved.";
      setStatus("Challenge complete.");
      completionModal.classList.remove("hidden");
      flagValue.textContent = state.flag || "FLAG_NOT_SET";
      guessButton.disabled = true;
      return;
    }

    completionModal.classList.add("hidden");
    roundEl.textContent = `Round ${state.round_number} / ${state.total_rounds}`;
    setStatus(`Find ${state.round_label} and place a precise map guess.`);
    if (activeScene !== state.scene_id) {
      switchToScene(state.scene_id);
      selectedLatLng = null;
      if (guessMarker) {
        map.removeLayer(guessMarker);
        guessMarker = null;
      }
      mapStatusEl.textContent = "Click anywhere on the map to place your guess marker.";
    }
    updateGuessButtonState();
  }

  async function fetchState() {
    const response = await fetch("/api/state", {
      method: "GET",
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    });
    if (!response.ok) {
      throw new Error("Failed to fetch challenge state.");
    }
    state = await response.json();
    renderState();
  }

  async function submitGuess() {
    if (!state || state.status !== "in_progress") {
      return;
    }
    if (!selectedLatLng) {
      mapStatusEl.textContent = "Select a point on the map first.";
      return;
    }

    guessButton.disabled = true;
    mapStatusEl.textContent = "Submitting guess...";

    const payload = {
      lat: selectedLatLng.lat,
      lng: selectedLatLng.lng,
      round_token: state.round_token
    };

    const response = await fetch("/api/guess", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify(payload)
    });

    const data = await response.json();
    if (!response.ok || !data.ok) {
      if (response.status === 429) {
        state.cooldown_remaining = Number(data.retry_after_seconds || state.rate_limit_seconds || 15);
        mapStatusEl.textContent = `Rate limit active. Wait ${state.cooldown_remaining}s to submit again.`;
      } else {
        mapStatusEl.textContent = "Place another marker and try again.";
        showToast("Wrong.");
        state.cooldown_remaining = Number(data.next_cooldown_seconds || state.rate_limit_seconds || 15);
      }
      updateGuessButtonState();
      return;
    }

    mapStatusEl.textContent = data.message || "Correct guess!";
    state = data;
    renderState();
  }

  guessButton.addEventListener("click", () => {
    submitGuess().catch((err) => {
      mapStatusEl.textContent = `Error: ${err.message}`;
      updateGuessButtonState();
    });
  });

  setInterval(() => {
    if (!state || state.status !== "in_progress") {
      return;
    }
    if (state.cooldown_remaining > 0) {
      state.cooldown_remaining -= 1;
      updateGuessButtonState();
    }
  }, 1000);

  try {
    buildMarzipanoViewer();
    fetchState().catch((err) => {
      setStatus(`Error: ${err.message}`);
    });
  } catch (err) {
    setStatus(`Startup error: ${err.message}`);
    guessButton.disabled = true;
  }
})();
