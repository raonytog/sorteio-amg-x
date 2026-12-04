(() => {
  const loginScreen = document.getElementById("login-screen");
  const resultScreen = document.getElementById("result-screen");
  const form = document.getElementById("code-form");
  const codeInput = document.getElementById("code-input");
  const submitBtn = document.getElementById("submit-btn");
  const errorMessage = document.getElementById("error-message");
  const drawnNameEl = document.getElementById("drawn-name");
  const backBtn = document.getElementById("back-btn");

  let cachedData = null;

  function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function loadDrawData() {
    if (cachedData) return cachedData;
    const response = await fetch("data.json", { cache: "no-store" });
    if (!response.ok) {
      throw new Error("Não foi possível carregar os dados do sorteio.");
    }
    cachedData = await response.json();
    return cachedData;
  }

  async function deriveBits(code, saltBytes, iterations, bitLength) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(code),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      bitLength
    );
    return new Uint8Array(bits);
  }

  async function deriveAesKey(code, saltBytes, iterations) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(code),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function lookupAndDecrypt(rawCode) {
    const code = rawCode.trim().toUpperCase().replace(/\s+/g, "");
    const data = await loadDrawData();

    if (!data.entries || data.entries.length === 0) {
      throw new Error("O sorteio ainda não foi gerado. Aguarde o organizador.");
    }

    const iterations = data.iterations || 200000;
    const lookupSalt = base64ToBytes(data.lookupSalt);
    const idBytes = await deriveBits(code, lookupSalt, iterations, 256);
    const lookupId = bytesToHex(idBytes);

    const entry = data.entries.find((item) => item.id === lookupId);
    if (!entry) {
      return null;
    }

    const encSalt = base64ToBytes(entry.salt);
    const iv = base64ToBytes(entry.iv);
    const ciphertext = base64ToBytes(entry.ciphertext);
    const aesKey = await deriveAesKey(code, encSalt, iterations);

    const plaintextBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      aesKey,
      ciphertext
    );

    const decoded = new TextDecoder().decode(plaintextBuffer).trim();
    const payload = JSON.parse(decoded);
    return payload.target;
  }

  function setError(message) {
    errorMessage.textContent = message;
    if (message) {
      codeInput.classList.remove("input-error");
      void codeInput.offsetWidth;
      codeInput.classList.add("input-error");
    } else {
      codeInput.classList.remove("input-error");
    }
  }

  function setLoading(isLoading) {
    submitBtn.disabled = isLoading;
    submitBtn.classList.toggle("loading", isLoading);
    codeInput.disabled = isLoading;
  }

  function showResult(targetName) {
    drawnNameEl.textContent = targetName;
    loginScreen.classList.add("hidden");
    resultScreen.classList.remove("hidden");
    codeInput.value = "";
  }

  function showLogin() {
    drawnNameEl.textContent = "";
    resultScreen.classList.add("hidden");
    loginScreen.classList.remove("hidden");
    setError("");
    codeInput.focus();
  }

  codeInput.addEventListener("input", () => {
    const cleaned = codeInput.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
    if (codeInput.value !== cleaned) {
      codeInput.value = cleaned;
    }
    if (errorMessage.textContent) {
      setError("");
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const code = codeInput.value.trim().toUpperCase();

    if (code.length !== 6) {
      setError("O código deve ter exatamente 6 caracteres.");
      codeInput.focus();
      return;
    }

    setError("");
    setLoading(true);

    try {
      const targetName = await lookupAndDecrypt(code);
      if (!targetName) {
        setError("Código inválido. Verifique e tente novamente.");
        codeInput.focus();
        codeInput.select();
        return;
      }
      showResult(targetName);
    } catch (err) {
      setError(err.message || "Erro ao verificar o código. Tente novamente.");
    } finally {
      setLoading(false);
    }
  });

  backBtn.addEventListener("click", showLogin);

  // Neve sutil de fundo
  function initSnow() {
    const canvas = document.getElementById("snow-canvas");
    if (!canvas || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      return;
    }
    const ctx = canvas.getContext("2d");
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const flakes = Array.from({ length: 42 }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      r: Math.random() * 2.2 + 0.8,
      speedY: Math.random() * 0.65 + 0.25,
      speedX: (Math.random() - 0.5) * 0.35,
      opacity: Math.random() * 0.45 + 0.15,
    }));

    window.addEventListener("resize", () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    });

    function draw() {
      ctx.clearRect(0, 0, width, height);
      for (const f of flakes) {
        ctx.beginPath();
        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(248, 245, 236, ${f.opacity})`;
        ctx.fill();

        f.y += f.speedY;
        f.x += f.speedX;

        if (f.y > height + 5) {
          f.y = -5;
          f.x = Math.random() * width;
        }
        if (f.x > width + 5) f.x = -5;
        if (f.x < -5) f.x = width + 5;
      }
      requestAnimationFrame(draw);
    }

    draw();
  }

  initSnow();
  codeInput.focus();
})();
