#!/usr/bin/env node
import { randomBytes, randomInt, pbkdf2Sync, createCipheriv } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(__dirname, "..");
const OUTPUT_PATH = resolve(ROOT_DIR, "data.json");

// Alfabeto sem caracteres ambíguos (sem 0/O, 1/I/L)
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const ADMIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const CODE_LENGTH = 6;
const ADMIN_PASSWORD_LENGTH = 12;
const PBKDF2_ITERATIONS = 200000;
const PADDED_BYTE_LENGTH = 128;

function parseArgs(argv) {
  const args = argv.slice(2);
  let filePath = null;
  let adminPassword = null;
  let showMatches = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--file" || arg === "-f") {
      filePath = args[++i];
    } else if (arg === "--admin-password") {
      adminPassword = args[++i];
    } else if (arg === "--show-matches") {
      showMatches = true;
    } else if (arg === "--help" || arg === "-h") {
      printUsage();
      process.exit(0);
    }
  }

  if (!filePath) {
    console.error("Erro: informe o arquivo JSON de famílias com --file <caminho>.");
    printUsage();
    process.exit(1);
  }

  const families = JSON.parse(readFileSync(resolve(filePath), "utf8"));
  return { families, adminPassword, showMatches };
}

function printUsage() {
  console.log(`Uso:
  node scripts/generate.mjs --file familias.json [--admin-password SENHA] [--show-matches]

Formato de familias.json:
  [
    { "id": 1, "name": "Família 1", "members": ["Nome A", "Nome B"] },
    { "id": 2, "name": "Família 2", "members": ["Nome C", "Nome D"] }
  ]`);
}

function shuffleCrypto(items) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function generateRandomString(alphabet, length) {
  let out = "";
  for (let i = 0; i < length; i++) {
    out += alphabet[randomInt(0, alphabet.length)];
  }
  return out;
}

function generateUniqueCode(existing) {
  while (true) {
    const code = generateRandomString(CODE_ALPHABET, CODE_LENGTH);
    if (!existing.has(code)) {
      existing.add(code);
      return code;
    }
  }
}

/**
 * Gera um ciclo único hamiltoniano (sem auto-sorteio e sem sub-ciclos)
 * onde nenhum participante tira alguém da própria família.
 */
function generateValidFamilyCycle(flatParticipants) {
  const n = flatParticipants.length;
  const maxFamilySize = Math.max(
    ...Object.values(
      flatParticipants.reduce((acc, p) => {
        acc[p.familyId] = (acc[p.familyId] || 0) + 1;
        return acc;
      }, {})
    )
  );

  if (maxFamilySize > Math.floor(n / 2)) {
    throw new Error(
      "Impossível gerar sorteio sem mesma família: uma família tem mais da metade dos participantes."
    );
  }

  const MAX_ATTEMPTS = 50000;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const order = shuffleCrypto(flatParticipants);
    let valid = true;
    for (let i = 0; i < n; i++) {
      const next = order[(i + 1) % n];
      if (order[i].familyId === next.familyId) {
        valid = false;
        break;
      }
    }
    if (valid) {
      return order;
    }
  }

  throw new Error("Não foi possível encontrar um ciclo válido após muitas tentativas.");
}

function padPayload(obj, minLen = PADDED_BYTE_LENGTH) {
  const raw = Buffer.from(JSON.stringify(obj), "utf8");
  const targetLen = Math.max(minLen, Math.ceil(raw.length / 64) * 64);
  if (raw.length >= targetLen) return raw;
  const pad = Buffer.alloc(targetLen - raw.length, 0x20);
  return Buffer.concat([raw, pad]);
}

function encryptAesGcm(secret, payloadObj, minPadLen = PADDED_BYTE_LENGTH) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const aesKey = pbkdf2Sync(secret, salt, PBKDF2_ITERATIONS, 32, "sha256");

  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  const padded = padPayload(payloadObj, minPadLen);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const ciphertextWithTag = Buffer.concat([encrypted, authTag]);

  return {
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: ciphertextWithTag.toString("base64"),
  };
}

function encryptParticipantEntry(code, giver, target, lookupSalt) {
  const lookupId = pbkdf2Sync(code, lookupSalt, PBKDF2_ITERATIONS, 32, "sha256").toString("hex");
  const enc = encryptAesGcm(code, { giver, target }, PADDED_BYTE_LENGTH);
  return {
    id: lookupId,
    ...enc,
  };
}

async function verifyDraw(data, participants, adminPassword) {
  const lookupSalt = Buffer.from(data.lookupSalt, "base64");
  const giverToTarget = new Map();
  const nameToFamily = new Map(participants.map((p) => [p.name, p.familyId]));
  const encoder = new TextEncoder();

  // 1. Verifica cada participante via Web Crypto API
  for (const p of participants) {
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(p.code),
      "PBKDF2",
      false,
      ["deriveBits", "deriveKey"]
    );

    const idBits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: lookupSalt, iterations: data.iterations, hash: "SHA-256" },
      keyMaterial,
      256
    );
    const idHex = Buffer.from(idBits).toString("hex");
    const entry = data.entries.find((e) => e.id === idHex);
    if (!entry) {
      throw new Error(`Falha na verificação: código de ${p.name} não encontrado.`);
    }

    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: Buffer.from(entry.salt, "base64"),
        iterations: data.iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(entry.iv, "base64") },
      aesKey,
      Buffer.from(entry.ciphertext, "base64")
    );

    const payload = JSON.parse(new TextDecoder().decode(decrypted).trim());
    if (payload.target !== p.target) {
      throw new Error(`Falha na verificação: resultado divergente para ${p.name}.`);
    }
    if (payload.target === p.name) {
      throw new Error(`Falha na verificação: ${p.name} tirou a si mesmo!`);
    }
    if (nameToFamily.get(payload.target) === p.familyId) {
      throw new Error(`Falha na verificação: ${p.name} tirou alguém da própria família!`);
    }
    giverToTarget.set(p.name, payload.target);
  }

  // 2. Verifica ciclo único completo (sem sub-ciclos)
  const visited = new Set();
  let current = participants[0].name;
  while (!visited.has(current)) {
    visited.add(current);
    current = giverToTarget.get(current);
  }
  if (visited.size !== participants.length || current !== participants[0].name) {
    throw new Error("Falha na verificação: o sorteio não formou um ciclo único!");
  }

  // 3. Verifica descriptografia do bloco admin
  const adminKeyMat = await crypto.subtle.importKey(
    "raw",
    encoder.encode(adminPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const adminAesKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: Buffer.from(data.admin.salt, "base64"),
      iterations: data.iterations,
      hash: "SHA-256",
    },
    adminKeyMat,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const adminPlain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(data.admin.iv, "base64") },
    adminAesKey,
    Buffer.from(data.admin.ciphertext, "base64")
  );
  const adminPayload = JSON.parse(new TextDecoder().decode(adminPlain).trim());
  const totalInAdmin = adminPayload.families.reduce((s, f) => s + f.members.length, 0);
  if (totalInAdmin !== participants.length) {
    throw new Error("Falha na verificação: contagem divergente no bloco admin.");
  }
}

async function main() {
  const { families, adminPassword: providedAdminPassword, showMatches } = parseArgs(process.argv);

  const flat = [];
  const seen = new Set();
  for (const fam of families) {
    for (const rawName of fam.members) {
      const name = rawName.trim();
      if (!name) continue;
      const key = name.toLowerCase();
      if (seen.has(key)) {
        throw new Error(`Nome duplicado encontrado: "${name}".`);
      }
      seen.add(key);
      flat.push({ name, familyId: fam.id, familyName: fam.name });
    }
  }

  if (flat.length < 3) {
    throw new Error("Informe pelo menos 3 participantes.");
  }

  const order = generateValidFamilyCycle(flat);
  const usedCodes = new Set();
  const participants = order.map((p, idx) => ({
    ...p,
    target: order[(idx + 1) % order.length].name,
    code: generateUniqueCode(usedCodes),
  }));

  const byName = new Map(participants.map((p) => [p.name, p]));
  const adminFamilies = families.map((fam) => ({
    id: fam.id,
    name: fam.name,
    members: fam.members.map((rawName) => {
      const p = byName.get(rawName.trim());
      return {
        name: p.name,
        code: p.code,
        target: p.target,
      };
    }),
  }));

  const adminPassword =
    providedAdminPassword || generateRandomString(ADMIN_ALPHABET, ADMIN_PASSWORD_LENGTH);

  const lookupSalt = randomBytes(16);
  const encryptedEntries = shuffleCrypto(
    participants.map((p) => encryptParticipantEntry(p.code, p.name, p.target, lookupSalt))
  );

  const encryptedAdmin = encryptAesGcm(
    adminPassword,
    { families: adminFamilies },
    256
  );

  const output = {
    version: 2,
    iterations: PBKDF2_ITERATIONS,
    lookupSalt: lookupSalt.toString("base64"),
    generatedAt: new Date().toISOString(),
    entries: encryptedEntries,
    admin: encryptedAdmin,
  };

  await verifyDraw(output, participants, adminPassword);
  writeFileSync(OUTPUT_PATH, JSON.stringify(output, null, 2) + "\n", "utf8");

  console.log(`\n✅ Sorteio gerado e criptografado em data.json (${participants.length} participantes, ${families.length} famílias).`);
  console.log("   Verificado: sem auto-sorteio, sem mesma família, sem sub-ciclos (ciclo único completo).\n");
  console.log(`🔑 Senha do Administrador (Owner): ${adminPassword}\n`);

  for (const fam of adminFamilies) {
    console.log(`${fam.name}:`);
    for (const m of fam.members) {
      if (showMatches) {
        console.log(`  - ${m.name.padEnd(18)} -> ${m.code}   (tirou: ${m.target})`);
      } else {
        console.log(`  - ${m.name.padEnd(18)} -> ${m.code}`);
      }
    }
  }
  console.log("");
}

main().catch((err) => {
  console.error("Erro:", err.message);
  process.exit(1);
});
