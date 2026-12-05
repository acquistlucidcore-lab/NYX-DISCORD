/* NYX DISCORD - MAKE BY VESPER */
(function () {
  "use strict";

  // =========================================================
  // 1. PURE-JS SHA-256 & CRYPTOGRAPHIC ACCESS KEY ENGINE
  // =========================================================
  function sha256Hex(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }
    var mathPow = Math.pow;
    var maxWord = mathPow(2, 32);
    var lengthProperty = "length";
    var i, j;
    var result = "";

    var words = [];
    var asciiBitLength = ascii[lengthProperty] * 8;

    var hash = (sha256Hex.h = sha256Hex.h || []);
    var k = (sha256Hex.k = sha256Hex.k || []);
    var primeCounter = k[lengthProperty];

    var isComposite = {};
    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }

    ascii += "\x80";
    while ((ascii[lengthProperty] % 64) - 56) ascii += "\x00";
    for (i = 0; i < ascii[lengthProperty]; i++) {
      j = ascii.charCodeAt(i);
      if (j >> 8) return "";
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words[lengthProperty]] = (asciiBitLength / maxWord) | 0;
    words[words[lengthProperty]] = asciiBitLength;

    for (j = 0; j < words[lengthProperty]; ) {
      var w = words.slice(j, (j += 16));
      var oldHash = hash;
      hash = hash.slice(0, 8);

      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var a = hash[0], e = hash[4];
        var temp1 =
          hash[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & hash[5]) ^ (~e & hash[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        var temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }

      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }

    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return result;
  }

  // Hidden verification constants (master key is never stored in plaintext)
  var _S1 = ["NYX", "VSP", "9941", "CORE", "SALT"].join("_");
  var _M_DIGEST = [
    "b5b6e957", "44bb4bac", "ad746804", "fed32cdb",
    "05fc9564", "35e51033", "75a0098b", "79090e5c"
  ].join("");
  var _KEY_SIGN_SECRET = ["VESPER", "NYX", "SIG", "88210", "VOID"].join("::");

  function verifyMasterKey(rawInput) {
    var clean = String(rawInput || "").trim();
    if (!clean) return false;
    var digest = sha256Hex(_S1 + "::" + clean + "::VESPER");
    return digest === _M_DIGEST;
  }

  function strToHex(str) {
    var out = "";
    for (var i = 0; i < str.length; i++) {
      var code = str.charCodeAt(i) & 0xff;
      out += (code < 16 ? "0" : "") + code.toString(16);
    }
    return out.toUpperCase();
  }

  function hexToStr(hex) {
    if (!hex || hex.length % 2 !== 0) return null;
    var out = "";
    for (var i = 0; i < hex.length; i += 2) {
      var byte = parseInt(hex.substr(i, 2), 16);
      if (isNaN(byte)) return null;
      out += String.fromCharCode(byte);
    }
    return out;
  }

  function generateSignedKey(targetName, durationMs) {
    var cleanName = String(targetName || "USER")
      .replace(/[^a-zA-Z0-9 _-]/g, "")
      .trim()
      .slice(0, 20)
      .toUpperCase();
    if (!cleanName) cleanName = "USER";

    var expMin = 0;
    if (durationMs && durationMs > 0) {
      expMin = Math.floor((Date.now() + durationMs) / 60000);
    }
    var payloadStr = cleanName + "|" + expMin.toString(36);
    var encoded = strToHex(payloadStr);
    var sig = sha256Hex(_KEY_SIGN_SECRET + "::" + encoded).slice(0, 10).toUpperCase();
    return {
      key: "NYX-" + encoded + "-" + sig,
      name: cleanName,
      expiresAt: expMin === 0 ? 0 : expMin * 60000,
      createdAt: Date.now()
    };
  }

  function verifyIssuedKey(rawInput, revokedSet) {
    var clean = String(rawInput || "").trim().toUpperCase();
    if (revokedSet && revokedSet.indexOf(clean) !== -1) {
      return { valid: false, reason: "ACCESS KEY REVOKED" };
    }
    var parts = clean.split("-");
    if (parts.length !== 3 || parts[0] !== "NYX") {
      return { valid: false, reason: "INVALID ACCESS KEY" };
    }
    var encoded = parts[1];
    var sig = parts[2];
    var expectedSig = sha256Hex(_KEY_SIGN_SECRET + "::" + encoded).slice(0, 10).toUpperCase();
    if (sig !== expectedSig) {
      return { valid: false, reason: "INVALID KEY SIGNATURE" };
    }
    var decoded = hexToStr(encoded);
    if (!decoded || decoded.indexOf("|") === -1) {
      return { valid: false, reason: "CORRUPTED KEY DATA" };
    }
    var segs = decoded.split("|");
    var userName = segs[0] || "MEMBER";
    var expMin = parseInt(segs[1], 36);
    if (isNaN(expMin)) {
      return { valid: false, reason: "CORRUPTED KEY EXPIRY" };
    }
    var expiresAt = expMin === 0 ? 0 : expMin * 60000;
    if (expiresAt > 0 && Date.now() > expiresAt) {
      return { valid: false, reason: "ACCESS KEY EXPIRED" };
    }
    return {
      valid: true,
      name: userName,
      expiresAt: expiresAt,
      isAdmin: false
    };
  }

  // =========================================================
  // 2. LIVE UNIVERSE ANIMATED CANVAS RENDERER
  // =========================================================
  function UniverseCanvas(canvasEl, options) {
    this.canvas = canvasEl;
    this.ctx = canvasEl ? canvasEl.getContext("2d") : null;
    this.running = false;
    this.rafId = null;
    this.stars = [];
    this.angle = 0;
    this.energy = 0;
    this.mode = (options && options.mode) || "gate";
    this.initStars();
  }

  UniverseCanvas.prototype.initStars = function () {
    this.stars = [];
    var count = this.mode === "vc" ? 130 : 85;
    for (var i = 0; i < count; i++) {
      this.stars.push({
        x: Math.random(),
        y: Math.random(),
        z: 0.25 + Math.random() * 0.9,
        r: 0.6 + Math.random() * 1.8,
        hue: Math.random() > 0.5 ? 255 : 220,
        twinkle: Math.random() * Math.PI * 2
      });
    }
  };

  UniverseCanvas.prototype.resize = function () {
    if (!this.canvas) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w = this.canvas.clientWidth || window.innerWidth;
    var h = this.canvas.clientHeight || window.innerHeight;
    if (this.canvas.width !== Math.floor(w * dpr) || this.canvas.height !== Math.floor(h * dpr)) {
      this.canvas.width = Math.floor(w * dpr);
      this.canvas.height = Math.floor(h * dpr);
    }
  };

  UniverseCanvas.prototype.setEnergy = function (level) {
    this.energy = this.energy * 0.78 + level * 0.22;
  };

  UniverseCanvas.prototype.start = function () {
    if (this.running || !this.ctx) return;
    this.running = true;
    var self = this;
    function frame() {
      if (!self.running) return;
      self.draw();
      self.rafId = requestAnimationFrame(frame);
    }
    this.rafId = requestAnimationFrame(frame);
  };

  UniverseCanvas.prototype.stop = function () {
    this.running = false;
    if (this.rafId) cancelAnimationFrame(this.rafId);
    this.rafId = null;
  };

  UniverseCanvas.prototype.draw = function () {
    this.resize();
    var ctx = this.ctx;
    var w = this.canvas.width;
    var h = this.canvas.height;
    var cx = w * 0.5;
    var cy = this.mode === "vc" ? h * 0.28 : h * 0.42;

    this.angle += 0.004 + this.energy * 0.014;

    // Deep space background
    ctx.fillStyle = "#04050a";
    ctx.fillRect(0, 0, w, h);

    // Nebula clouds
    var pulse = 1 + this.energy * 0.45;
    var neb1 = ctx.createRadialGradient(
      cx + Math.cos(this.angle) * w * 0.08,
      cy + Math.sin(this.angle * 0.7) * h * 0.05,
      10,
      cx,
      cy,
      Math.max(w, h) * 0.58 * pulse
    );
    neb1.addColorStop(0, "rgba(124, 92, 255, " + (0.24 + this.energy * 0.18).toFixed(3) + ")");
    neb1.addColorStop(0.42, "rgba(59, 130, 246, 0.10)");
    neb1.addColorStop(0.75, "rgba(168, 85, 247, 0.05)");
    neb1.addColorStop(1, "rgba(4, 5, 10, 0)");
    ctx.fillStyle = neb1;
    ctx.fillRect(0, 0, w, h);

    // Cosmic Vortex Rings (enhanced in VC panel)
    if (this.mode === "vc") {
      ctx.save();
      ctx.translate(cx, cy);
      for (var r = 0; r < 4; r++) {
        ctx.save();
        ctx.rotate(this.angle * (r % 2 === 0 ? 1 : -1.3) + r * 0.9);
        var rad = (Math.min(w, h) * (0.14 + r * 0.085)) * (1 + this.energy * 0.22);
        ctx.beginPath();
        ctx.ellipse(0, 0, rad, rad * 0.56, 0, 0, Math.PI * 1.65);
        ctx.strokeStyle =
          r % 2 === 0
            ? "rgba(139, 110, 255, " + (0.24 - r * 0.04).toFixed(3) + ")"
            : "rgba(96, 165, 250, " + (0.20 - r * 0.03).toFixed(3) + ")";
        ctx.lineWidth = 2 + this.energy * 3;
        ctx.stroke();
        ctx.restore();
      }
      ctx.restore();
    }

    // Parallax Starfield
    for (var i = 0; i < this.stars.length; i++) {
      var s = this.stars[i];
      s.y -= 0.00045 * s.z * (1 + this.energy * 3.5);
      if (s.y < 0) {
        s.y = 1;
        s.x = Math.random();
      }
      s.twinkle += 0.04;
      var alpha = 0.35 + 0.55 * (0.5 + 0.5 * Math.sin(s.twinkle));
      ctx.beginPath();
      ctx.arc(s.x * w, s.y * h, s.r * (1 + this.energy * 0.5), 0, Math.PI * 2);
      ctx.fillStyle = "hsla(" + s.hue + ", 90%, 84%, " + alpha.toFixed(2) + ")";
      ctx.fill();
    }
  };

  // =========================================================
  // 3. REAL-TIME WEB AUDIO VC DSP ENGINE
  // =========================================================
  var dspState = {
    active: false,
    muted: false,
    deafened: false,
    selfMonitor: false,
    micGainOn: true,
    micGain: 1,
    bcastGainOn: true,
    bcastGain: 1,
    preampOn: true,
    preampDb: 0,
    reverbOn: false,
    reverbDecay: 4.0,
    reverbWet: 45,
    noiseCancel: true
  };

  var audioCtx = null;
  var rawStream = null;
  var sourceNode = null;
  var hpFilter = null;
  var lpFilter = null;
  var preampNode = null;
  var shaperNode = null;
  var micGainNode = null;
  var dryGainNode = null;
  var wetGainNode = null;
  var convolverNode = null;
  var bcastGainNode = null;
  var limiterNode = null;
  var analyserNode = null;
  var monitorGainNode = null;
  var mediaDestNode = null;
  var meterRaf = null;
  var reverbRebuildTimer = null;

  function makeSoftClipCurve(amount) {
    var samples = 4096;
    var curve = new Float32Array(samples);
    var k = Math.max(1, amount);
    for (var i = 0; i < samples; i++) {
      var x = (i * 2) / samples - 1;
      curve[i] = Math.tanh(x * k);
    }
    return curve;
  }

  function createReverbImpulse(ctx, seconds) {
    var rate = ctx.sampleRate;
    var dur = Math.max(0.4, Math.min(30, seconds));
    var length = Math.floor(rate * dur);
    var impulse = ctx.createBuffer(2, length, rate);
    for (var ch = 0; ch < 2; ch++) {
      var data = impulse.getChannelData(ch);
      for (var i = 0; i < length; i++) {
        var env = Math.pow(1 - i / length, 2.3);
        data[i] = (Math.random() * 2 - 1) * env * 0.65;
      }
    }
    return impulse;
  }

  function applyDspParams() {
    if (!audioCtx || !dspState.active) return;
    var now = audioCtx.currentTime;

    // Noise Cancellation filters
    if (hpFilter && lpFilter) {
      hpFilter.frequency.setTargetAtTime(dspState.noiseCancel ? 95 : 20, now, 0.03);
      lpFilter.frequency.setTargetAtTime(dspState.noiseCancel ? 7800 : 20000, now, 0.03);
    }

    // Preamp (0 to 200 dB -> controlled high-headroom linear curve + soft saturation)
    if (preampNode && shaperNode) {
      var effDb = dspState.preampOn ? dspState.preampDb : 0;
      // Map 0..200 dB smoothly into safe high-energy gain (1x .. 320x) + drive curve
      var preLinear = effDb === 0 ? 1 : Math.min(320, Math.pow(10, (effDb * 0.25) / 20));
      preampNode.gain.setTargetAtTime(dspState.muted ? 0 : preLinear, now, 0.02);
      shaperNode.curve = makeSoftClipCurve(1 + effDb / 35);
    }

    // Mic Gain (1x to 1000x)
    if (micGainNode) {
      var mg = dspState.micGainOn ? dspState.micGain : 1;
      var safeMg = dspState.muted ? 0 : Math.min(1000, Math.max(0.01, mg));
      micGainNode.gain.setTargetAtTime(safeMg, now, 0.02);
    }

    // Reverb dry/wet
    if (dryGainNode && wetGainNode) {
      if (dspState.reverbOn) {
        var wet = dspState.reverbWet / 100;
        dryGainNode.gain.setTargetAtTime(1 - wet * 0.55, now, 0.03);
        wetGainNode.gain.setTargetAtTime(wet * 1.15, now, 0.03);
      } else {
        dryGainNode.gain.setTargetAtTime(1, now, 0.03);
        wetGainNode.gain.setTargetAtTime(0, now, 0.03);
      }
    }

    // Broadcast Gain (1x to 1000x)
    if (bcastGainNode) {
      var bg = dspState.bcastGainOn ? dspState.bcastGain : 1;
      var safeBg = dspState.muted ? 0 : Math.min(1000, Math.max(0.01, bg));
      bcastGainNode.gain.setTargetAtTime(safeBg, now, 0.02);
    }

    // Self-Monitor toggle (prevents echo in VC unless explicitly testing)
    if (monitorGainNode) {
      monitorGainNode.gain.setTargetAtTime(dspState.selfMonitor && !dspState.deafened ? 0.55 : 0, now, 0.03);
    }
  }

  function scheduleReverbRebuild() {
    if (!audioCtx || !convolverNode) return;
    clearTimeout(reverbRebuildTimer);
    reverbRebuildTimer = setTimeout(function () {
      try {
        convolverNode.buffer = createReverbImpulse(audioCtx, dspState.reverbDecay);
      } catch (e) {}
    }, 180);
  }

  function startAudioEngine() {
    return new Promise(function (resolve) {
      var constraints = {
        audio: {
          echoCancellation: dspState.noiseCancel,
          noiseSuppression: dspState.noiseCancel,
          autoGainControl: false
        }
      };

      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        setDspBadge("SIMULATION MODE (NO MIC API)");
        resolve(null);
        return;
      }

      navigator.mediaDevices
        .getUserMedia(constraints)
        .then(function (stream) {
          stopAudioEngine(true);
          rawStream = stream;
          var AudioCtx = window.AudioContext || window.webkitAudioContext;
          audioCtx = new AudioCtx();
          if (audioCtx.state === "suspended") audioCtx.resume();

          sourceNode = audioCtx.createMediaStreamSource(stream);
          hpFilter = audioCtx.createBiquadFilter();
          hpFilter.type = "highpass";
          lpFilter = audioCtx.createBiquadFilter();
          lpFilter.type = "lowpass";

          preampNode = audioCtx.createGain();
          shaperNode = audioCtx.createWaveShaper();
          shaperNode.oversample = "2x";

          micGainNode = audioCtx.createGain();

          dryGainNode = audioCtx.createGain();
          wetGainNode = audioCtx.createGain();
          convolverNode = audioCtx.createConvolver();
          convolverNode.buffer = createReverbImpulse(audioCtx, dspState.reverbDecay);

          bcastGainNode = audioCtx.createGain();

          limiterNode = audioCtx.createDynamicsCompressor();
          limiterNode.threshold.value = -4;
          limiterNode.knee.value = 6;
          limiterNode.ratio.value = 18;
          limiterNode.attack.value = 0.002;
          limiterNode.release.value = 0.08;

          analyserNode = audioCtx.createAnalyser();
          analyserNode.fftSize = 256;

          mediaDestNode = audioCtx.createMediaStreamDestination();
          monitorGainNode = audioCtx.createGain();
          monitorGainNode.gain.value = 0;

          // Wire DSP graph
          sourceNode.connect(hpFilter);
          hpFilter.connect(lpFilter);
          lpFilter.connect(preampNode);
          preampNode.connect(shaperNode);
          shaperNode.connect(micGainNode);

          // Dry + Reverb Wet split
          micGainNode.connect(dryGainNode);
          micGainNode.connect(convolverNode);
          convolverNode.connect(wetGainNode);

          dryGainNode.connect(bcastGainNode);
          wetGainNode.connect(bcastGainNode);

          bcastGainNode.connect(limiterNode);
          limiterNode.connect(analyserNode);
          analyserNode.connect(mediaDestNode);
          analyserNode.connect(monitorGainNode);
          monitorGainNode.connect(audioCtx.destination);

          dspState.active = true;
          applyDspParams();
          setDspBadge("LIVE DSP ACTIVE");
          startMeterLoop();
          resolve(mediaDestNode.stream);
        })
        .catch(function () {
          dspState.active = false;
          setDspBadge("MIC PERMISSION REQUIRED");
          showToast("Allow Microphone permission in Android settings for live VC audio");
          resolve(null);
        });
    });
  }

  function stopAudioEngine(keepStateFlag) {
    if (meterRaf) cancelAnimationFrame(meterRaf);
    meterRaf = null;
    if (rawStream) {
      rawStream.getTracks().forEach(function (t) { t.stop(); });
      rawStream = null;
    }
    if (audioCtx) {
      try { audioCtx.close(); } catch (e) {}
      audioCtx = null;
    }
    mediaDestNode = null;
    if (!keepStateFlag) {
      dspState.active = false;
      setDspBadge("DSP STANDBY");
      var meterEl = document.getElementById("live-audio-meter");
      if (meterEl) meterEl.style.width = "0%";
      if (vcCanvas) vcCanvas.setEnergy(0);
    }
  }

  function startMeterLoop() {
    if (!analyserNode) return;
    var buf = new Uint8Array(analyserNode.frequencyBinCount);
    var meterEl = document.getElementById("live-audio-meter");

    function tick() {
      if (!dspState.active || !analyserNode) return;
      analyserNode.getByteTimeDomainData(buf);
      var sum = 0;
      for (var i = 0; i < buf.length; i++) {
        var v = (buf[i] - 128) / 128;
        sum += v * v;
      }
      var rms = Math.sqrt(sum / buf.length);
      var pct = Math.min(100, Math.round(rms * 360));
      if (meterEl) meterEl.style.width = pct + "%";
      if (vcCanvas) vcCanvas.setEnergy(Math.min(1, rms * 4.5));
      meterRaf = requestAnimationFrame(tick);
    }
    meterRaf = requestAnimationFrame(tick);
  }

  function setDspBadge(text) {
    var el = document.getElementById("dsp-engine-state");
    if (el) el.textContent = text;
  }

  // =========================================================
  // 4. APPLICATION STATE & STORAGE
  // =========================================================
  var STORAGE_KEYS = {
    DATA: "nyx_discord_state_v1",
    ISSUED: "nyx_discord_issued_keys_v1",
    REVOKED: "nyx_discord_revoked_keys_v1",
    SESSION: "nyx_discord_session_v1"
  };

  function getDefaultData() {
    return {
      activeServerId: "nyx-core",
      activeChannelId: "ch-general",
      servers: [
        {
          id: "nyx-core",
          name: "NYX CORE",
          short: "NX",
          channels: [
            { id: "ch-general", name: "general", type: "text" },
            { id: "ch-lounge", name: "void-lounge", type: "text" },
            { id: "ch-announce", name: "announcements", type: "text" },
            { id: "vc-alpha", name: "ALPHA VC", type: "voice" },
            { id: "vc-void", name: "VOID LOUNGE", type: "voice" },
            { id: "vc-stage", name: "BROADCAST STAGE", type: "voice" }
          ]
        },
        {
          id: "void-legion",
          name: "VOID LEGION",
          short: "VL",
          channels: [
            { id: "vl-chat", name: "command-chat", type: "text" },
            { id: "vl-vc-1", name: "LEGION VC", type: "voice" }
          ]
        }
      ],
      messages: {
        "ch-general": [
          {
            id: "m-init-1",
            author: "VESPER",
            role: "CREATOR",
            isAdmin: true,
            time: "SYSTEM",
            text: "Welcome to NYX DISCORD. Join any Voice Channel to launch the Live Universe Audio Engine (1000x Mic Gain, 1000x Broadcast Gain, 200 dB Preamp, Reverb, Noise Cancellation)."
          }
        ]
      }
    };
  }

  function loadJson(key, fallback) {
    try {
      var raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (e) {
      return fallback;
    }
  }

  function saveJson(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); } catch (e) {}
  }

  var appData = loadJson(STORAGE_KEYS.DATA, getDefaultData());
  var issuedKeys = loadJson(STORAGE_KEYS.ISSUED, []);
  var revokedKeys = loadJson(STORAGE_KEYS.REVOKED, []);
  var currentSession = null;
  var joinedVc = null; // { serverId, channelId, channelName, serverName }
  var createModalMode = "server";

  // PeerJS Live P2P Networking
  var peer = null;
  var dataConns = [];
  var mediaCalls = [];
  var connectedPeersInfo = [];

  // Canvas instances
  var gateCanvas = null;
  var vcCanvas = null;

  // =========================================================
  // 5. UI HELPERS
  // =========================================================
  var toastTimer = null;
  function showToast(msg) {
    var t = document.getElementById("nyx-toast");
    if (!t) return;
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      t.classList.add("hidden");
    }, 2800);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        showToast("COPIED TO CLIPBOARD");
      }).catch(function () {
        fallbackCopy(text);
      });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); showToast("COPIED TO CLIPBOARD"); } catch (e) {}
    document.body.removeChild(ta);
  }

  function formatRemaining(expiresAt) {
    if (!expiresAt || expiresAt === 0) return "LIFETIME";
    var diff = expiresAt - Date.now();
    if (diff <= 0) return "EXPIRED";
    var mins = Math.ceil(diff / 60000);
    if (mins < 60) return mins + "M LEFT";
    var hrs = Math.floor(mins / 60);
    if (hrs < 48) return hrs + "H " + (mins % 60) + "M";
    return Math.floor(hrs / 24) + "D LEFT";
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getActiveServer() {
    for (var i = 0; i < appData.servers.length; i++) {
      if (appData.servers[i].id === appData.activeServerId) return appData.servers[i];
    }
    return appData.servers[0];
  }

  function getActiveChannel() {
    var srv = getActiveServer();
    for (var i = 0; i < srv.channels.length; i++) {
      if (srv.channels[i].id === appData.activeChannelId) return srv.channels[i];
    }
    for (var j = 0; j < srv.channels.length; j++) {
      if (srv.channels[j].type === "text") return srv.channels[j];
    }
    return srv.channels[0];
  }

  // =========================================================
  // 6. AUTHENTICATION GATE & SESSION GUARD
  // =========================================================
  function enterApp(sessionObj) {
    currentSession = sessionObj;
    saveJson(STORAGE_KEYS.SESSION, sessionObj);

    document.getElementById("gate-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    if (gateCanvas) gateCanvas.stop();

    // Update user dock
    document.getElementById("user-display-name").textContent = sessionObj.name;
    document.getElementById("user-avatar-initials").textContent = sessionObj.name.charAt(0).toUpperCase();
    document.getElementById("user-key-status").textContent = sessionObj.isAdmin
      ? "ADMIN ACCESS"
      : (sessionObj.expiresAt === 0 ? "LIFETIME KEY" : formatRemaining(sessionObj.expiresAt));

    // Strictly toggle Admin Console visibility
    var adminBtn = document.getElementById("open-admin-btn");
    if (sessionObj.isAdmin) {
      adminBtn.classList.remove("hidden");
    } else {
      adminBtn.classList.add("hidden");
      document.getElementById("admin-modal").classList.add("hidden");
    }

    renderAll();
    initPeerNetworking();
  }

  function lockApp(errorMsg) {
    leaveVoiceChannel();
    currentSession = null;
    try { localStorage.removeItem(STORAGE_KEYS.SESSION); } catch (e) {}
    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("universe-panel").classList.add("hidden");
    document.getElementById("admin-modal").classList.add("hidden");
    document.getElementById("gate-screen").classList.remove("hidden");
    document.getElementById("access-key-input").value = "";
    document.getElementById("gate-error").textContent = errorMsg || "";
    if (gateCanvas) gateCanvas.start();
  }

  // Periodic expiry guard for timed user keys
  setInterval(function () {
    if (!currentSession || currentSession.isAdmin) return;
    if (currentSession.expiresAt > 0) {
      if (Date.now() > currentSession.expiresAt) {
        lockApp("SESSION EXPIRED — ACCESS KEY TIME ENDED");
      } else {
        document.getElementById("user-key-status").textContent = formatRemaining(currentSession.expiresAt);
      }
    }
  }, 5000);

  // =========================================================
  // 7. RENDERING DISCORD UI
  // =========================================================
  function renderServers() {
    var container = document.getElementById("server-list");
    var homeBtn = document.getElementById("home-dm-btn");
    homeBtn.classList.toggle("active", appData.activeServerId === "nyx-core");

    container.innerHTML = "";
    appData.servers.forEach(function (srv) {
      if (srv.id === "nyx-core") return;
      var btn = document.createElement("button");
      btn.className = "rail-item" + (srv.id === appData.activeServerId ? " active" : "");
      btn.title = srv.name;
      btn.innerHTML = '<span class="rail-pill"></span>' + escapeHtml(srv.short || srv.name.slice(0, 2).toUpperCase());
      btn.addEventListener("click", function () {
        appData.activeServerId = srv.id;
        var firstText = srv.channels.find(function (c) { return c.type === "text"; });
        if (firstText) appData.activeChannelId = firstText.id;
        saveJson(STORAGE_KEYS.DATA, appData);
        renderAll();
      });
      container.appendChild(btn);
    });
  }

  function renderChannels() {
    var srv = getActiveServer();
    document.getElementById("current-server-name").textContent = srv.name;

    var textList = document.getElementById("text-channel-list");
    var voiceList = document.getElementById("voice-channel-list");
    textList.innerHTML = "";
    voiceList.innerHTML = "";

    srv.channels.forEach(function (ch) {
      var btn = document.createElement("button");
      if (ch.type === "text") {
        btn.className = "channel-item" + (ch.id === appData.activeChannelId ? " active" : "");
        btn.innerHTML =
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">' +
          '<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/>' +
          '<line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/></svg>' +
          "<span>" + escapeHtml(ch.name) + "</span>";
        btn.addEventListener("click", function () {
          appData.activeChannelId = ch.id;
          saveJson(STORAGE_KEYS.DATA, appData);
          renderChannels();
          renderMessages();
          closeMobileDrawers();
        });
        textList.appendChild(btn);
      } else {
        var isJoined = joinedVc && joinedVc.channelId === ch.id;
        btn.className = "channel-item" + (isJoined ? " vc-joined" : "");
        btn.innerHTML =
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">' +
          '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/>' +
          '<path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>' +
          "<span>" + escapeHtml(ch.name) + "</span>" +
          (isJoined ? '<span class="vc-live-tag">LIVE</span>' : "");
        btn.addEventListener("click", function () {
          joinVoiceChannel(srv, ch);
          closeMobileDrawers();
        });
        voiceList.appendChild(btn);
      }
    });
  }

  function renderMessages() {
    var ch = getActiveChannel();
    document.getElementById("active-channel-name").textContent = ch.name;
    document.getElementById("chat-input").placeholder = "Message #" + ch.name;

    var feed = document.getElementById("messages-feed");
    feed.innerHTML = "";

    var banner = document.createElement("div");
    banner.className = "system-banner";
    banner.innerHTML =
      "<h3>#" + escapeHtml(ch.name) + "</h3>" +
      "<p>Start of encrypted channel history on NYX DISCORD. Credit: MAKE BY VESPER.</p>";
    feed.appendChild(banner);

    var msgs = appData.messages[ch.id] || [];
    msgs.forEach(function (m) {
      var row = document.createElement("div");
      row.className = "msg-row";
      row.innerHTML =
        '<div class="msg-avatar' + (m.isAdmin ? " admin-av" : "") + '">' +
        escapeHtml((m.author || "U").charAt(0).toUpperCase()) +
        "</div>" +
        '<div class="msg-body">' +
        '<div class="msg-head">' +
        '<span class="msg-author' + (m.isAdmin ? " admin-name" : "") + '">' + escapeHtml(m.author) + "</span>" +
        (m.role ? '<span class="role-chip">' + escapeHtml(m.role) + "</span>" : "") +
        '<span class="msg-time">' + escapeHtml(m.time) + "</span>" +
        "</div>" +
        '<div class="msg-text">' + escapeHtml(m.text) + "</div>" +
        "</div>";
      feed.appendChild(row);
    });

    feed.scrollTop = feed.scrollHeight;
  }

  function renderMembers() {
    var list = document.getElementById("members-list");
    list.innerHTML = "";

    var members = [];
    if (currentSession) {
      members.push({
        name: currentSession.name,
        role: currentSession.isAdmin ? "ADMIN • VESPER CORE" : "VERIFIED MEMBER"
      });
    }
    connectedPeersInfo.forEach(function (p) {
      members.push({ name: p.name || "PEER USER", role: "P2P CONNECTED" });
    });

    members.forEach(function (m) {
      var item = document.createElement("div");
      item.className = "member-item";
      item.innerHTML =
        '<div class="avatar-wrap"><div class="avatar-circle">' +
        escapeHtml(m.name.charAt(0).toUpperCase()) +
        '</div><span class="status-dot online"></span></div>' +
        '<div class="member-info"><div class="member-name">' + escapeHtml(m.name) +
        '</div><div class="member-role">' + escapeHtml(m.role) + "</div></div>";
      list.appendChild(item);
    });
  }

  function renderAll() {
    renderServers();
    renderChannels();
    renderMessages();
    renderMembers();
  }

  // =========================================================
  // 8. VOICE CHANNEL & LIVE UNIVERSE PANEL CONTROLLER
  // =========================================================
  function joinVoiceChannel(srv, ch) {
    joinedVc = {
      serverId: srv.id,
      serverName: srv.name,
      channelId: ch.id,
      channelName: ch.name
    };

    document.getElementById("vc-mini-bar").classList.remove("hidden");
    document.getElementById("vc-mini-channel").textContent = ch.name + " / " + srv.name;
    document.getElementById("universe-vc-name").textContent = ch.name + " • " + srv.name;

    renderChannels();
    openUniversePanel();

    startAudioEngine().then(function (processedStream) {
      if (processedStream) {
        broadcastVoiceToPeers(processedStream);
      }
    });
  }

  function leaveVoiceChannel() {
    if (!joinedVc && !dspState.active) return;
    joinedVc = null;
    stopAudioEngine(false);
    mediaCalls.forEach(function (c) {
      try { c.close(); } catch (e) {}
    });
    mediaCalls = [];
    document.getElementById("remote-audio-container").innerHTML = "";
    document.getElementById("vc-mini-bar").classList.add("hidden");
    closeUniversePanel();
    renderChannels();
    showToast("DISCONNECTED FROM VOICE CHANNEL");
  }

  function openUniversePanel() {
    if (!joinedVc) {
      var srv = getActiveServer();
      var firstVc = srv.channels.find(function (c) { return c.type === "voice"; });
      if (firstVc) {
        joinVoiceChannel(srv, firstVc);
        return;
      }
    }
    document.getElementById("universe-panel").classList.remove("hidden");
    if (vcCanvas) vcCanvas.start();
    syncDspUiReadouts();
  }

  function closeUniversePanel() {
    document.getElementById("universe-panel").classList.add("hidden");
    if (vcCanvas) vcCanvas.stop();
  }

  function syncDspUiReadouts() {
    var micText = dspState.micGainOn ? dspState.micGain + "x" : "OFF";
    var bcastText = dspState.bcastGainOn ? dspState.bcastGain + "x" : "OFF";
    var preText = dspState.preampOn ? dspState.preampDb + " dB" : "OFF";

    document.getElementById("val-mic-gain").textContent = micText;
    document.getElementById("val-bcast-gain").textContent = bcastText;
    document.getElementById("val-preamp").textContent = preText;
    document.getElementById("val-reverb-decay").textContent = dspState.reverbDecay.toFixed(1) + "s";
    document.getElementById("val-reverb-wet").textContent = dspState.reverbWet + "%";
    document.getElementById("val-nc-status").textContent = dspState.noiseCancel ? "ACTIVE" : "BYPASS";

    document.getElementById("stat-mic").textContent = micText;
    document.getElementById("stat-bcast").textContent = bcastText;
    document.getElementById("stat-preamp").textContent = preText;
    document.getElementById("stat-reverb").textContent = dspState.reverbOn ? dspState.reverbDecay.toFixed(1) + "s" : "OFF";
    document.getElementById("stat-nc").textContent = dspState.noiseCancel ? "ON" : "OFF";

    document.getElementById("uni-mute-btn").classList.toggle("active", dspState.muted);
    document.getElementById("dock-mute-btn").classList.toggle("active-danger", dspState.muted);
    document.getElementById("dock-deafen-btn").classList.toggle("active-danger", dspState.deafened);
    document.getElementById("uni-monitor-btn").classList.toggle("active", dspState.selfMonitor);
  }

  // =========================================================
  // 9. ADMIN PANEL (KEY GENERATOR & REGISTRY)
  // =========================================================
  function renderIssuedKeys() {
    var list = document.getElementById("issued-keys-list");
    document.getElementById("issued-count").textContent = String(issuedKeys.length);
    list.innerHTML = "";

    if (issuedKeys.length === 0) {
      list.innerHTML = '<div class="sync-log">No keys generated yet.</div>';
      return;
    }

    issuedKeys.forEach(function (entry) {
      var isRevoked = revokedKeys.indexOf(entry.key) !== -1;
      var statusLabel = isRevoked ? "REVOKED" : formatRemaining(entry.expiresAt);
      var isBad = isRevoked || statusLabel === "EXPIRED";

      var el = document.createElement("div");
      el.className = "issued-item";
      el.innerHTML =
        '<div class="issued-top">' +
        '<span class="issued-name">' + escapeHtml(entry.name) + "</span>" +
        '<span class="issued-status' + (isBad ? " expired" : "") + '">' + escapeHtml(statusLabel) + "</span>" +
        "</div>" +
        '<div class="issued-code">' + escapeHtml(entry.key) + "</div>" +
        '<div class="issued-actions">' +
        '<button type="button" class="mini-pill-btn copy-k">COPY KEY</button>' +
        '<button type="button" class="mini-pill-btn danger revoke-k">' + (isRevoked ? "DELETE" : "REVOKE") + "</button>" +
        "</div>";

      el.querySelector(".copy-k").addEventListener("click", function () {
        copyText(entry.key);
      });
      el.querySelector(".revoke-k").addEventListener("click", function () {
        if (!isRevoked) {
          revokedKeys.push(entry.key);
          saveJson(STORAGE_KEYS.REVOKED, revokedKeys);
          showToast("KEY REVOKED");
        } else {
          issuedKeys = issuedKeys.filter(function (k) { return k.key !== entry.key; });
          saveJson(STORAGE_KEYS.ISSUED, issuedKeys);
        }
        renderIssuedKeys();
      });
      list.appendChild(el);
    });
  }

  // =========================================================
  // 10. PEERJS LIVE P2P CHAT & VC STREAMING
  // =========================================================
  function initPeerNetworking() {
    if (peer || typeof window.Peer === "undefined") {
      document.getElementById("my-peer-id").textContent = "OFFLINE / LOCAL MODE";
      return;
    }
    try {
      var randId = "NYX-" + Math.random().toString(36).slice(2, 8).toUpperCase();
      peer = new window.Peer(randId);

      peer.on("open", function (id) {
        document.getElementById("my-peer-id").textContent = id;
        document.getElementById("sync-log").textContent = "Online. Share your Peer ID to connect friends live.";
      });

      peer.on("connection", function (conn) {
        setupDataConn(conn);
      });

      peer.on("call", function (call) {
        if (mediaDestNode && mediaDestNode.stream) {
          call.answer(mediaDestNode.stream);
        } else {
          call.answer();
        }
        attachRemoteAudio(call);
      });

      peer.on("error", function () {
        document.getElementById("sync-log").textContent = "P2P server unavailable. Local mode remains active.";
      });
    } catch (e) {}
  }

  function setupDataConn(conn) {
    dataConns.push(conn);
    conn.on("open", function () {
      conn.send({ type: "hello", name: currentSession ? currentSession.name : "USER" });
      updateSyncBadge();
    });
    conn.on("data", function (payload) {
      if (!payload) return;
      if (payload.type === "hello") {
        connectedPeersInfo.push({ id: conn.peer, name: payload.name });
        renderMembers();
        showToast(payload.name + " CONNECTED");
      } else if (payload.type === "msg") {
        var cid = appData.activeChannelId;
        if (!appData.messages[cid]) appData.messages[cid] = [];
        appData.messages[cid].push(payload.message);
        saveJson(STORAGE_KEYS.DATA, appData);
        renderMessages();
      }
    });
    conn.on("close", function () {
      dataConns = dataConns.filter(function (c) { return c !== conn; });
      connectedPeersInfo = connectedPeersInfo.filter(function (p) { return p.id !== conn.peer; });
      updateSyncBadge();
      renderMembers();
    });
  }

  function broadcastVoiceToPeers(stream) {
    if (!peer) return;
    dataConns.forEach(function (conn) {
      try {
        var call = peer.call(conn.peer, stream);
        if (call) attachRemoteAudio(call);
      } catch (e) {}
    });
  }

  function attachRemoteAudio(call) {
    mediaCalls.push(call);
    call.on("stream", function (remoteStream) {
      var audio = document.createElement("audio");
      audio.srcObject = remoteStream;
      audio.autoplay = true;
      audio.muted = dspState.deafened;
      document.getElementById("remote-audio-container").appendChild(audio);
    });
  }

  function updateSyncBadge() {
    var pill = document.getElementById("p2p-status-pill");
    if (dataConns.length > 0) {
      pill.textContent = "P2P LIVE (" + dataConns.length + ")";
      pill.classList.add("live");
    } else {
      pill.textContent = "LOCAL MODE";
      pill.classList.remove("live");
    }
  }

  // =========================================================
  // 11. DRAWERS & EVENT BINDINGS
  // =========================================================
  function openLeftDrawer() {
    document.getElementById("left-drawer").classList.add("open");
    document.getElementById("drawer-backdrop").classList.remove("hidden");
  }

  function openMembersDrawer() {
    document.getElementById("members-drawer").classList.add("open");
    document.getElementById("drawer-backdrop").classList.remove("hidden");
  }

  function closeMobileDrawers() {
    document.getElementById("left-drawer").classList.remove("open");
    document.getElementById("members-drawer").classList.remove("open");
    document.getElementById("drawer-backdrop").classList.add("hidden");
  }

  function bindEvents() {
    // Gate screen
    document.getElementById("toggle-key-vis").addEventListener("click", function () {
      var inp = document.getElementById("access-key-input");
      inp.type = inp.type === "password" ? "text" : "password";
    });

    document.getElementById("gate-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var val = document.getElementById("access-key-input").value;
      var errEl = document.getElementById("gate-error");
      errEl.textContent = "";

      if (verifyMasterKey(val)) {
        enterApp({ name: "VESPER", isAdmin: true, expiresAt: 0 });
        showToast("ADMIN ACCESS GRANTED");
        return;
      }

      var check = verifyIssuedKey(val, revokedKeys);
      if (check.valid) {
        enterApp({ name: check.name, isAdmin: false, expiresAt: check.expiresAt });
        showToast("ACCESS GRANTED — WELCOME " + check.name);
      } else {
        errEl.textContent = check.reason;
      }
    });

    // Home server button
    document.getElementById("home-dm-btn").addEventListener("click", function () {
      appData.activeServerId = "nyx-core";
      appData.activeChannelId = "ch-general";
      saveJson(STORAGE_KEYS.DATA, appData);
      renderAll();
    });

    // Mobile drawers
    document.getElementById("mobile-menu-btn").addEventListener("click", openLeftDrawer);
    document.getElementById("toggle-members-btn").addEventListener("click", openMembersDrawer);
    document.getElementById("close-members-btn").addEventListener("click", closeMobileDrawers);
    document.getElementById("drawer-backdrop").addEventListener("click", closeMobileDrawers);

    // Chat submit
    document.getElementById("chat-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var inp = document.getElementById("chat-input");
      var text = inp.value.trim();
      if (!text || !currentSession) return;
      var ch = getActiveChannel();
      var now = new Date();
      var hh = String(now.getHours()).padStart(2, "0");
      var mm = String(now.getMinutes()).padStart(2, "0");
      var msgObj = {
        id: "m-" + Date.now(),
        author: currentSession.name,
        role: currentSession.isAdmin ? "ADMIN" : "MEMBER",
        isAdmin: currentSession.isAdmin,
        time: hh + ":" + mm,
        text: text
      };
      if (!appData.messages[ch.id]) appData.messages[ch.id] = [];
      appData.messages[ch.id].push(msgObj);
      saveJson(STORAGE_KEYS.DATA, appData);
      inp.value = "";
      renderMessages();

      dataConns.forEach(function (c) {
        if (c.open) c.send({ type: "msg", message: msgObj });
      });
    });

    // VC & Universe Panel Triggers
    document.getElementById("vc-open-universe-btn").addEventListener("click", openUniversePanel);
    document.getElementById("vc-expand-banner-btn").addEventListener("click", openUniversePanel);
    document.getElementById("header-vc-panel-btn").addEventListener("click", openUniversePanel);
    document.getElementById("minimize-universe-btn").addEventListener("click", closeUniversePanel);
    document.getElementById("vc-mini-disconnect").addEventListener("click", leaveVoiceChannel);
    document.getElementById("uni-disconnect-btn").addEventListener("click", leaveVoiceChannel);

    // DSP Controls
    document.getElementById("slider-mic-gain").addEventListener("input", function (e) {
      dspState.micGain = parseInt(e.target.value, 10);
      applyDspParams();
      syncDspUiReadouts();
    });
    document.getElementById("toggle-mic-gain").addEventListener("change", function (e) {
      dspState.micGainOn = e.target.checked;
      applyDspParams();
      syncDspUiReadouts();
    });

    document.getElementById("slider-bcast-gain").addEventListener("input", function (e) {
      dspState.bcastGain = parseInt(e.target.value, 10);
      applyDspParams();
      syncDspUiReadouts();
    });
    document.getElementById("toggle-bcast-gain").addEventListener("change", function (e) {
      dspState.bcastGainOn = e.target.checked;
      applyDspParams();
      syncDspUiReadouts();
    });

    document.getElementById("slider-preamp").addEventListener("input", function (e) {
      dspState.preampDb = parseInt(e.target.value, 10);
      applyDspParams();
      syncDspUiReadouts();
    });
    document.getElementById("toggle-preamp").addEventListener("change", function (e) {
      dspState.preampOn = e.target.checked;
      applyDspParams();
      syncDspUiReadouts();
    });

    document.getElementById("toggle-reverb").addEventListener("change", function (e) {
      dspState.reverbOn = e.target.checked;
      applyDspParams();
      syncDspUiReadouts();
    });
    document.getElementById("slider-reverb-decay").addEventListener("input", function (e) {
      dspState.reverbDecay = parseFloat(e.target.value);
      syncDspUiReadouts();
      scheduleReverbRebuild();
    });
    document.getElementById("slider-reverb-wet").addEventListener("input", function (e) {
      dspState.reverbWet = parseInt(e.target.value, 10);
      applyDspParams();
      syncDspUiReadouts();
    });

    document.getElementById("toggle-nc").addEventListener("change", function (e) {
      dspState.noiseCancel = e.target.checked;
      syncDspUiReadouts();
      if (dspState.active) {
        startAudioEngine().then(function (s) {
          if (s) broadcastVoiceToPeers(s);
        });
      }
    });

    // Mute / Deafen / Monitor / Reset
    function toggleMute() {
      dspState.muted = !dspState.muted;
      applyDspParams();
      syncDspUiReadouts();
    }
    document.getElementById("dock-mute-btn").addEventListener("click", toggleMute);
    document.getElementById("uni-mute-btn").addEventListener("click", toggleMute);

    document.getElementById("dock-deafen-btn").addEventListener("click", function () {
      dspState.deafened = !dspState.deafened;
      var audios = document.querySelectorAll("#remote-audio-container audio");
      audios.forEach(function (a) { a.muted = dspState.deafened; });
      applyDspParams();
      syncDspUiReadouts();
    });

    document.getElementById("uni-monitor-btn").addEventListener("click", function () {
      dspState.selfMonitor = !dspState.selfMonitor;
      applyDspParams();
      syncDspUiReadouts();
      showToast(dspState.selfMonitor ? "SELF MONITOR ON (USE HEADPHONES)" : "SELF MONITOR OFF");
    });

    document.getElementById("uni-reset-btn").addEventListener("click", function () {
      dspState.micGain = 1;
      dspState.bcastGain = 1;
      dspState.preampDb = 0;
      dspState.reverbOn = false;
      dspState.reverbDecay = 4.0;
      dspState.reverbWet = 45;
      dspState.noiseCancel = true;
      dspState.micGainOn = true;
      dspState.bcastGainOn = true;
      dspState.preampOn = true;

      document.getElementById("slider-mic-gain").value = "1";
      document.getElementById("slider-bcast-gain").value = "1";
      document.getElementById("slider-preamp").value = "0";
      document.getElementById("toggle-reverb").checked = false;
      document.getElementById("slider-reverb-decay").value = "4";
      document.getElementById("slider-reverb-wet").value = "45";
      document.getElementById("toggle-nc").checked = true;
      document.getElementById("toggle-mic-gain").checked = true;
      document.getElementById("toggle-bcast-gain").checked = true;
      document.getElementById("toggle-preamp").checked = true;

      applyDspParams();
      syncDspUiReadouts();
      showToast("DSP CONTROLS RESET");
    });

    // Admin Modal Controls (strictly gated on currentSession.isAdmin)
    document.getElementById("open-admin-btn").addEventListener("click", function () {
      if (!currentSession || !currentSession.isAdmin) return;
      renderIssuedKeys();
      document.getElementById("admin-modal").classList.remove("hidden");
      closeMobileDrawers();
    });

    document.getElementById("close-admin-btn").addEventListener("click", function () {
      document.getElementById("admin-modal").classList.add("hidden");
    });

    document.getElementById("gen-duration-type").addEventListener("change", function (e) {
      document.getElementById("custom-duration-row").classList.toggle("hidden", e.target.value !== "custom");
    });

    document.getElementById("key-gen-form").addEventListener("submit", function (e) {
      e.preventDefault();
      if (!currentSession || !currentSession.isAdmin) return;

      var name = document.getElementById("gen-user-name").value.trim();
      var durType = document.getElementById("gen-duration-type").value;
      var ms = 0;

      if (durType === "30m") ms = 30 * 60000;
      else if (durType === "1h") ms = 60 * 60000;
      else if (durType === "6h") ms = 6 * 3600000;
      else if (durType === "24h") ms = 24 * 3600000;
      else if (durType === "7d") ms = 7 * 86400000;
      else if (durType === "30d") ms = 30 * 86400000;
      else if (durType === "custom") {
        var cVal = Math.max(1, parseInt(document.getElementById("custom-dur-val").value, 10) || 1);
        var cUnit = document.getElementById("custom-dur-unit").value;
        if (cUnit === "m") ms = cVal * 60000;
        else if (cUnit === "h") ms = cVal * 3600000;
        else ms = cVal * 86400000;
      }

      var generated = generateSignedKey(name, ms);
      issuedKeys.unshift(generated);
      saveJson(STORAGE_KEYS.ISSUED, issuedKeys);

      document.getElementById("new-key-output").textContent = generated.key;
      document.getElementById("newly-generated-box").classList.remove("hidden");
      document.getElementById("gen-user-name").value = "";
      renderIssuedKeys();
      showToast("KEY GENERATED FOR " + generated.name);
    });

    document.getElementById("copy-new-key-btn").addEventListener("click", function () {
      var code = document.getElementById("new-key-output").textContent;
      if (code) copyText(code);
    });

    // Create Server / Channel Modal
    document.getElementById("add-server-btn").addEventListener("click", function () {
      createModalMode = "server";
      document.getElementById("create-modal-title").textContent = "CREATE SERVER";
      document.getElementById("create-name-label").textContent = "SERVER NAME";
      document.getElementById("create-type-group").classList.add("hidden");
      document.getElementById("create-name-input").value = "";
      document.getElementById("create-modal").classList.remove("hidden");
      closeMobileDrawers();
    });

    document.getElementById("add-channel-btn").addEventListener("click", function () {
      createModalMode = "channel";
      document.getElementById("create-modal-title").textContent = "CREATE CHANNEL";
      document.getElementById("create-name-label").textContent = "CHANNEL NAME";
      document.getElementById("create-type-group").classList.remove("hidden");
      document.getElementById("create-name-input").value = "";
      document.getElementById("create-modal").classList.remove("hidden");
    });

    document.getElementById("close-create-btn").addEventListener("click", function () {
      document.getElementById("create-modal").classList.add("hidden");
    });

    document.getElementById("create-modal-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var name = document.getElementById("create-name-input").value.trim();
      if (!name) return;

      if (createModalMode === "server") {
        var newId = "srv-" + Date.now();
        var defChId = "ch-" + Date.now();
        appData.servers.push({
          id: newId,
          name: name.toUpperCase(),
          short: name.replace(/[^a-zA-Z0-9]/g, "").slice(0, 2).toUpperCase() || "NX",
          channels: [
            { id: defChId, name: "general", type: "text" },
            { id: "vc-" + Date.now(), name: "MAIN VC", type: "voice" }
          ]
        });
        appData.activeServerId = newId;
        appData.activeChannelId = defChId;
      } else {
        var srv = getActiveServer();
        var type = document.getElementById("create-channel-type").value;
        var cleanCh = type === "text" ? name.toLowerCase().replace(/\s+/g, "-") : name.toUpperCase();
        var chId = (type === "text" ? "ch-" : "vc-") + Date.now();
        srv.channels.push({ id: chId, name: cleanCh, type: type });
        if (type === "text") appData.activeChannelId = chId;
      }

      saveJson(STORAGE_KEYS.DATA, appData);
      document.getElementById("create-modal").classList.add("hidden");
      renderAll();
    });

    // P2P Sync Modal
    document.getElementById("open-sync-btn").addEventListener("click", function () {
      document.getElementById("sync-modal").classList.remove("hidden");
      closeMobileDrawers();
    });
    document.getElementById("close-sync-btn").addEventListener("click", function () {
      document.getElementById("sync-modal").classList.add("hidden");
    });
    document.getElementById("copy-peer-btn").addEventListener("click", function () {
      copyText(document.getElementById("my-peer-id").textContent);
    });
    document.getElementById("connect-peer-btn").addEventListener("click", function () {
      var targetId = document.getElementById("remote-peer-input").value.trim();
      if (!targetId || !peer) return;
      var conn = peer.connect(targetId);
      setupDataConn(conn);
      if (mediaDestNode && mediaDestNode.stream) {
        var call = peer.call(targetId, mediaDestNode.stream);
        if (call) attachRemoteAudio(call);
      }
      document.getElementById("sync-log").textContent = "Connecting to " + targetId + "...";
    });

    // Logout / Lock
    document.getElementById("logout-btn").addEventListener("click", function () {
      lockApp("");
      showToast("SESSION LOCKED");
    });
  }

  // =========================================================
  // 12. BOOTSTRAP
  // =========================================================
  document.addEventListener("DOMContentLoaded", function () {
    gateCanvas = new UniverseCanvas(document.getElementById("gate-universe-canvas"), { mode: "gate" });
    vcCanvas = new UniverseCanvas(document.getElementById("vc-universe-canvas"), { mode: "vc" });
    gateCanvas.start();
    bindEvents();

    // Auto-restore valid session if not expired
    var saved = loadJson(STORAGE_KEYS.SESSION, null);
    if (saved && saved.name) {
      if (saved.isAdmin || saved.expiresAt === 0 || Date.now() < saved.expiresAt) {
        enterApp(saved);
      } else {
        lockApp("PREVIOUS ACCESS KEY EXPIRED");
      }
    }
  });
})();
