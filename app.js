(() => {
  const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const CODE_LENGTH = 6;
  const PADDED_BYTE_LENGTH = 128;

  const EYE_OPEN_SVG = `
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>
    </svg>`;

  const EYE_OFF_SVG = `
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
      <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
      <line x1="1" y1="1" x2="23" y2="23"/>
      <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/>
    </svg>`;

  // Elementos principais
  const mainContainer = document.getElementById("main-container");
  const loadingScreen = document.getElementById("loading-screen");
  const loginScreen = document.getElementById("login-screen");
  const resultScreen = document.getElementById("result-screen");
  const adminLoginScreen = document.getElementById("admin-login-screen");
  const adminScreen = document.getElementById("admin-screen");

  // Participante
  const form = document.getElementById("code-form");
  const codeInput = document.getElementById("code-input");
  const submitBtn = document.getElementById("submit-btn");
  const errorMessage = document.getElementById("error-message");
  const resultLabelEl = document.getElementById("result-label");
  const drawnNameEl = document.getElementById("drawn-name");
  const backBtn = document.getElementById("back-btn");
  const openAdminBtn = document.getElementById("open-admin-btn");

  // Admin Login
  const adminLoginForm = document.getElementById("admin-login-form");
  const adminPasswordInput = document.getElementById("admin-password-input");
  const toggleAdminPwBtn = document.getElementById("toggle-admin-pw-btn");
  const adminErrorMessage = document.getElementById("admin-error-message");
  const adminSubmitBtn = document.getElementById("admin-submit-btn");
  const adminLoginBackBtn = document.getElementById("admin-login-back-btn");

  // Admin Dashboard
  const adminMeta = document.getElementById("admin-meta");
  const adminLogoutBtn = document.getElementById("admin-logout-btn");
  const redrawBtn = document.getElementById("redraw-btn");
  const copyCodesBtn = document.getElementById("copy-codes-btn");
  const hideAllBtn = document.getElementById("hide-all-btn");
  const publishBanner = document.getElementById("publish-banner");
  const downloadDataBtn = document.getElementById("download-data-btn");
  const toggleGhPublishBtn = document.getElementById("toggle-gh-publish-btn");
  const ghPublishForm = document.getElementById("gh-publish-form");
  const ghRepoInput = document.getElementById("gh-repo-input");
  const ghBranchInput = document.getElementById("gh-branch-input");
  const ghTokenInput = document.getElementById("gh-token-input");
  const ghPublishSubmitBtn = document.getElementById("gh-publish-submit-btn");
  const ghPublishStatus = document.getElementById("gh-publish-status");
  const adminFamiliesList = document.getElementById("admin-families-list");

  let cachedData = null;
  let adminSession = null; // { password, families, dataJson }

  toggleAdminPwBtn.innerHTML = EYE_OPEN_SVG;

  // Helpers de conversão e criptografia
  function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function randomIntCrypto(max) {
    const arr = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    let val;
    do {
      crypto.getRandomValues(arr);
      val = arr[0];
    } while (val >= limit);
    return val % max;
  }

  function shuffleCrypto(items) {
    const arr = [...items];
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomIntCrypto(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }

  function generateUniqueCode(existing) {
    while (true) {
      let code = "";
      for (let i = 0; i < CODE_LENGTH; i++) {
        code += CODE_ALPHABET[randomIntCrypto(CODE_ALPHABET.length)];
      }
      if (!existing.has(code)) {
        existing.add(code);
        return code;
      }
    }
  }

  async function loadDrawData(force = false) {
    if (cachedData && !force) return cachedData;
    const response = await fetch(`data.json?t=${Date.now()}`, { cache: "no-store" });
    if (!response.ok) {
      throw new Error("Não foi possível carregar os dados do sorteio.");
    }
    cachedData = await response.json();
    return cachedData;
  }

  async function deriveBits(secret, saltBytes, iterations, bitLength) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
      keyMaterial,
      bitLength
    );
    return new Uint8Array(bits);
  }

  async function deriveAesKey(secret, saltBytes, iterations, usages) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      usages
    );
  }

  async function decryptAesGcm(secret, block, iterations) {
    const salt = base64ToBytes(block.salt);
    const iv = base64ToBytes(block.iv);
    const ciphertext = base64ToBytes(block.ciphertext);
    const aesKey = await deriveAesKey(secret, salt, iterations, ["decrypt"]);
    const plaintextBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      aesKey,
      ciphertext
    );
    return JSON.parse(new TextDecoder().decode(plaintextBuffer).trim());
  }

  async function encryptAesGcm(secret, payloadObj, iterations, minPadLen = PADDED_BYTE_LENGTH) {
    const encoder = new TextEncoder();
    const raw = encoder.encode(JSON.stringify(payloadObj));
    const targetLen = Math.max(minPadLen, Math.ceil(raw.length / 64) * 64);
    const padded = new Uint8Array(targetLen);
    padded.fill(0x20);
    padded.set(raw);

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aesKey = await deriveAesKey(secret, salt, iterations, ["encrypt"]);
    const encryptedBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aesKey,
      padded
    );

    return {
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(encryptedBuf)),
    };
  }

  // Controle de telas
  function showScreen(screenEl, wide = false) {
    document.documentElement.classList.remove("auto-reveal");
    [loadingScreen, loginScreen, resultScreen, adminLoginScreen, adminScreen].forEach((el) => {
      el.classList.toggle("hidden", el !== screenEl);
    });
    mainContainer.classList.toggle("container-wide", wide);
  }

  function setError(el, inputEl, message) {
    el.textContent = message;
    if (message) {
      inputEl.classList.remove("input-error");
      void inputEl.offsetWidth;
      inputEl.classList.add("input-error");
    } else {
      inputEl.classList.remove("input-error");
    }
  }

  function setLoading(btn, isLoading, inputToDisable = null) {
    btn.disabled = isLoading;
    btn.classList.toggle("loading", isLoading);
    if (inputToDisable) inputToDisable.disabled = isLoading;
  }

  // Fluxo do Participante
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
    if (!entry) return null;

    const payload = await decryptAesGcm(code, entry, iterations);
    return { giver: payload.giver || "", target: payload.target };
  }

  function showRevealResult(result) {
    resultLabelEl.textContent = result.giver
      ? `${result.giver}, você tirou...`
      : "Você tirou...";
    drawnNameEl.textContent = result.target;
    codeInput.value = "";
    showScreen(resultScreen, false);
  }

  codeInput.addEventListener("input", () => {
    const cleaned = codeInput.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6);
    if (codeInput.value !== cleaned) codeInput.value = cleaned;
    if (errorMessage.textContent) setError(errorMessage, codeInput, "");
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const code = codeInput.value.trim().toUpperCase();

    if (code.length !== 6) {
      setError(errorMessage, codeInput, "O código deve ter exatamente 6 caracteres.");
      codeInput.focus();
      return;
    }

    setError(errorMessage, codeInput, "");
    setLoading(submitBtn, true, codeInput);

    try {
      const result = await lookupAndDecrypt(code);
      if (!result || !result.target) {
        setError(errorMessage, codeInput, "Código inválido. Verifique e tente novamente.");
        codeInput.focus();
        codeInput.select();
        return;
      }
      showRevealResult(result);
    } catch (err) {
      setError(errorMessage, codeInput, err.message || "Erro ao verificar o código.");
    } finally {
      setLoading(submitBtn, false, codeInput);
    }
  });

  backBtn.addEventListener("click", () => {
    drawnNameEl.textContent = "";
    setError(errorMessage, codeInput, "");
    if (window.location.hash || window.location.search) {
      history.replaceState(null, "", window.location.pathname);
    }
    showScreen(loginScreen, false);
    codeInput.focus();
  });

  function getDirectLink(code) {
    const base = `${window.location.origin}${window.location.pathname}`;
    return `${base}#${code}`;
  }

  async function tryAutoRevealFromUrl() {
    const hashCode = window.location.hash.replace(/^#/, "").trim();
    const queryCode =
      new URLSearchParams(window.location.search).get("c") ||
      new URLSearchParams(window.location.search).get("code") ||
      "";
    const rawCode = (hashCode || queryCode).toUpperCase().replace(/[^A-Z0-9]/g, "");

    if (rawCode.length !== CODE_LENGTH) {
      showScreen(loginScreen, false);
      codeInput.focus();
      return;
    }

    showScreen(loadingScreen, false);
    try {
      const result = await lookupAndDecrypt(rawCode);
      if (!result || !result.target) {
        showScreen(loginScreen, false);
        codeInput.value = rawCode;
        setError(errorMessage, codeInput, "Código inválido no link. Verifique e tente novamente.");
        codeInput.focus();
        return;
      }
      showRevealResult(result);
    } catch (err) {
      showScreen(loginScreen, false);
      setError(errorMessage, codeInput, err.message || "Erro ao verificar o link.");
    }
  }

  window.addEventListener("hashchange", tryAutoRevealFromUrl);

  // Fluxo de Login Admin
  openAdminBtn.addEventListener("click", () => {
    setError(adminErrorMessage, adminPasswordInput, "");
    adminPasswordInput.value = "";
    adminPasswordInput.type = "password";
    toggleAdminPwBtn.innerHTML = EYE_OPEN_SVG;
    showScreen(adminLoginScreen, false);
    adminPasswordInput.focus();
  });

  adminLoginBackBtn.addEventListener("click", () => {
    adminPasswordInput.value = "";
    setError(adminErrorMessage, adminPasswordInput, "");
    showScreen(loginScreen, false);
    codeInput.focus();
  });

  toggleAdminPwBtn.addEventListener("click", () => {
    const isHidden = adminPasswordInput.type === "password";
    adminPasswordInput.type = isHidden ? "text" : "password";
    toggleAdminPwBtn.innerHTML = isHidden ? EYE_OFF_SVG : EYE_OPEN_SVG;
  });

  adminLoginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = adminPasswordInput.value.trim();
    if (!password) {
      setError(adminErrorMessage, adminPasswordInput, "Informe a senha de administrador.");
      adminPasswordInput.focus();
      return;
    }

    setError(adminErrorMessage, adminPasswordInput, "");
    setLoading(adminSubmitBtn, true, adminPasswordInput);

    try {
      const data = await loadDrawData();
      if (!data.admin) {
        throw new Error("Painel de administrador não configurado neste sorteio.");
      }

      const iterations = data.iterations || 200000;
      const adminPayload = await decryptAesGcm(password, data.admin, iterations);

      adminSession = {
        password,
        families: adminPayload.families,
        dataJson: data,
      };
      adminPasswordInput.value = "";
      publishBanner.classList.add("hidden");
      ghPublishForm.classList.add("hidden");
      ghPublishStatus.textContent = "";
      renderAdminPanel();
      showScreen(adminScreen, true);
    } catch {
      setError(adminErrorMessage, adminPasswordInput, "Senha de administrador incorreta.");
      adminPasswordInput.focus();
      adminPasswordInput.select();
    } finally {
      setLoading(adminSubmitBtn, false, adminPasswordInput);
    }
  });

  // Renderização do Painel Admin
  function formatDatePtBr(iso) {
    if (!iso) return "—";
    try {
      return new Intl.DateTimeFormat("pt-BR", {
        dateStyle: "short",
        timeStyle: "short",
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  }

  function renderAdminPanel() {
    if (!adminSession) return;
    const { families, dataJson } = adminSession;
    const total = families.reduce((sum, f) => sum + f.members.length, 0);
    adminMeta.textContent = `${total} participantes em ${families.length} famílias • Gerado em ${formatDatePtBr(dataJson.generatedAt)}`;

    adminFamiliesList.innerHTML = "";

    for (const family of families) {
      const card = document.createElement("article");
      card.className = "family-card";

      const title = document.createElement("h2");
      title.className = "family-card-title";
      title.innerHTML = `<span>${escapeHtml(family.name)}</span><span class="family-count">${family.members.length} pessoas</span>`;
      card.appendChild(title);

      const list = document.createElement("div");
      list.className = "member-list";

      for (const member of family.members) {
        const row = document.createElement("div");
        row.className = "member-row";

        const nameEl = document.createElement("span");
        nameEl.className = "member-name";
        nameEl.textContent = member.name;

        const codeBtn = document.createElement("button");
        codeBtn.type = "button";
        codeBtn.className = "code-chip";
        codeBtn.textContent = member.code;
        codeBtn.title = "Clique para copiar o link direto";
        codeBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(getDirectLink(member.code));
            codeBtn.classList.add("copied");
            codeBtn.textContent = "LINK COPIADO";
            setTimeout(() => {
              codeBtn.classList.remove("copied");
              codeBtn.textContent = member.code;
            }, 1200);
          } catch {
            // fallback silencioso
          }
        });

        const targetCell = document.createElement("div");
        targetCell.className = "target-cell";

        const targetVal = document.createElement("span");
        targetVal.className = "target-value masked";
        targetVal.textContent = "••••••••";
        targetVal.dataset.target = member.target;
        targetVal.dataset.revealed = "false";

        const eyeBtn = document.createElement("button");
        eyeBtn.type = "button";
        eyeBtn.className = "icon-btn";
        eyeBtn.innerHTML = EYE_OPEN_SVG;
        eyeBtn.title = `Mostrar quem ${member.name} sorteou`;
        eyeBtn.setAttribute("aria-label", `Mostrar quem ${member.name} sorteou`);

        eyeBtn.addEventListener("click", () => {
          const revealed = targetVal.dataset.revealed === "true";
          if (revealed) {
            targetVal.textContent = "••••••••";
            targetVal.classList.add("masked");
            targetVal.dataset.revealed = "false";
            eyeBtn.innerHTML = EYE_OPEN_SVG;
            eyeBtn.title = `Mostrar quem ${member.name} sorteou`;
          } else {
            targetVal.textContent = `→ ${targetVal.dataset.target}`;
            targetVal.classList.remove("masked");
            targetVal.dataset.revealed = "true";
            eyeBtn.innerHTML = EYE_OFF_SVG;
            eyeBtn.title = `Ocultar quem ${member.name} sorteou`;
          }
        });

        targetCell.appendChild(targetVal);
        targetCell.appendChild(eyeBtn);

        row.appendChild(nameEl);
        row.appendChild(codeBtn);
        row.appendChild(targetCell);
        list.appendChild(row);
      }

      card.appendChild(list);
      adminFamiliesList.appendChild(card);
    }
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  hideAllBtn.addEventListener("click", () => {
    const targets = adminFamiliesList.querySelectorAll(".target-value");
    targets.forEach((el) => {
      el.textContent = "••••••••";
      el.classList.add("masked");
      el.dataset.revealed = "false";
      const btn = el.parentElement.querySelector(".icon-btn");
      if (btn) btn.innerHTML = EYE_OPEN_SVG;
    });
  });

  copyCodesBtn.addEventListener("click", async () => {
    if (!adminSession) return;
    const lines = ["🎄 Links individuais do Amigo Secreto:\n"];
    for (const fam of adminSession.families) {
      lines.push(`${fam.name}:`);
      for (const m of fam.members) {
        lines.push(`- ${m.name}: ${getDirectLink(m.code)}`);
      }
      lines.push("");
    }
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      const original = copyCodesBtn.textContent;
      copyCodesBtn.textContent = "✅ Links copiados!";
      setTimeout(() => {
        copyCodesBtn.textContent = original;
      }, 1800);
    } catch {
      alert("Não foi possível copiar automaticamente.");
    }
  });

  // Refazer sorteio no navegador (mesmas regras: ciclo único + sem mesma família)
  function generateValidFamilyCycleBrowser(flatParticipants) {
    const n = flatParticipants.length;
    const MAX_ATTEMPTS = 50000;
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const order = shuffleCrypto(flatParticipants);
      let valid = true;
      for (let i = 0; i < n; i++) {
        if (order[i].familyId === order[(i + 1) % n].familyId) {
          valid = false;
          break;
        }
      }
      if (valid) return order;
    }
    throw new Error("Não foi possível gerar um novo ciclo válido.");
  }

  redrawBtn.addEventListener("click", async () => {
    if (!adminSession) return;
    const confirmed = window.confirm(
      "Deseja refazer o sorteio agora?\n\nSerão gerados novos pares (sem auto-sorteio, sem mesma família e sem sub-ciclos), mantendo os mesmos links e códigos de todos os participantes."
    );
    if (!confirmed) return;

    setLoading(redrawBtn, true);

    try {
      const { families, password, dataJson } = adminSession;
      const iterations = dataJson.iterations || 200000;

      const flat = [];
      const existingCodes = new Map();
      const usedCodes = new Set();
      for (const fam of families) {
        for (const m of fam.members) {
          flat.push({ name: m.name, familyId: fam.id, familyName: fam.name });
          if (m.code) {
            existingCodes.set(m.name, m.code);
            usedCodes.add(m.code);
          }
        }
      }

      const order = generateValidFamilyCycleBrowser(flat);
      const participants = order.map((p, idx) => ({
        ...p,
        target: order[(idx + 1) % order.length].name,
        code: existingCodes.get(p.name) || generateUniqueCode(usedCodes),
      }));

      // Verificação explícita das regras antes de criptografar
      const familyOf = new Map(participants.map((p) => [p.name, p.familyId]));
      for (const p of participants) {
        if (p.name === p.target) {
          throw new Error("Erro interno: auto-sorteio detectado.");
        }
        if (familyOf.get(p.name) === familyOf.get(p.target)) {
          throw new Error("Erro interno: sorteio dentro da mesma família detectado.");
        }
      }

      const byName = new Map(participants.map((p) => [p.name, p]));
      const newFamilies = families.map((fam) => ({
        id: fam.id,
        name: fam.name,
        members: fam.members.map((m) => {
          const p = byName.get(m.name);
          return { name: p.name, code: p.code, target: p.target };
        }),
      }));

      const lookupSalt = crypto.getRandomValues(new Uint8Array(16));
      const entries = [];
      for (const p of shuffleCrypto(participants)) {
        const idBytes = await deriveBits(p.code, lookupSalt, iterations, 256);
        const enc = await encryptAesGcm(
          p.code,
          { giver: p.name, target: p.target },
          iterations,
          PADDED_BYTE_LENGTH
        );
        entries.push({ id: bytesToHex(idBytes), ...enc });
      }

      const encryptedAdmin = await encryptAesGcm(
        password,
        { families: newFamilies },
        iterations,
        256
      );

      const newDataJson = {
        version: 2,
        iterations,
        lookupSalt: bytesToBase64(lookupSalt),
        generatedAt: new Date().toISOString(),
        entries,
        admin: encryptedAdmin,
      };

      adminSession = {
        password,
        families: newFamilies,
        dataJson: newDataJson,
      };
      cachedData = newDataJson;

      renderAdminPanel();
      publishBanner.classList.remove("hidden");
      ghPublishStatus.textContent = "";
      ghPublishStatus.className = "gh-status";
    } catch (err) {
      alert(err.message || "Erro ao refazer o sorteio.");
    } finally {
      setLoading(redrawBtn, false);
    }
  });

  downloadDataBtn.addEventListener("click", () => {
    if (!adminSession) return;
    const jsonStr = JSON.stringify(adminSession.dataJson, null, 2) + "\n";
    const blob = new Blob([jsonStr], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "data.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  toggleGhPublishBtn.addEventListener("click", () => {
    ghPublishForm.classList.toggle("hidden");
  });

  ghPublishForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!adminSession) return;

    const repo = ghRepoInput.value.trim();
    const branch = ghBranchInput.value.trim() || "main";
    const token = ghTokenInput.value.trim();
    if (!repo || !token) return;

    setLoading(ghPublishSubmitBtn, true);
    ghPublishStatus.textContent = "Enviando para o GitHub...";
    ghPublishStatus.className = "gh-status";

    try {
      const apiUrl = `https://api.github.com/repos/${repo}/contents/data.json`;
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
      };

      let sha = undefined;
      const getRes = await fetch(`${apiUrl}?ref=${encodeURIComponent(branch)}`, { headers });
      if (getRes.ok) {
        const existing = await getRes.json();
        sha = existing.sha;
      } else if (getRes.status !== 404) {
        throw new Error(`Erro ao consultar repositório (HTTP ${getRes.status}).`);
      }

      const contentStr = JSON.stringify(adminSession.dataJson, null, 2) + "\n";
      const contentBytes = new TextEncoder().encode(contentStr);
      const putRes = await fetch(apiUrl, {
        method: "PUT",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: "chore: refaz sorteio do amigo secreto",
          content: bytesToBase64(contentBytes),
          branch,
          ...(sha ? { sha } : {}),
        }),
      });

      if (!putRes.ok) {
        const errBody = await putRes.json().catch(() => ({}));
        throw new Error(errBody.message || `Falha ao publicar (HTTP ${putRes.status}).`);
      }

      ghTokenInput.value = "";
      ghPublishStatus.textContent = "✅ Publicado! O GitHub Pages atualizará em ~1 minuto.";
      ghPublishStatus.className = "gh-status ok";
    } catch (err) {
      ghPublishStatus.textContent = `❌ ${err.message}`;
      ghPublishStatus.className = "gh-status err";
    } finally {
      setLoading(ghPublishSubmitBtn, false);
    }
  });

  adminLogoutBtn.addEventListener("click", () => {
    adminSession = null;
    adminFamiliesList.innerHTML = "";
    publishBanner.classList.add("hidden");
    ghPublishForm.classList.add("hidden");
    ghTokenInput.value = "";
    showScreen(loginScreen, false);
    codeInput.focus();
  });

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
  tryAutoRevealFromUrl();
})();
