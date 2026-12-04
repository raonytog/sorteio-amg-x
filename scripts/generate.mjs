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
const CODE_LENGTH = 6;
const PBKDF2_ITERATIONS = 200000;
const PADDED_BYTE_LENGTH = 128;

function parseArgs(argv) {
  const args = argv.slice(2);
  let filePath = null;
  let showMatches = false;
  const names = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--file" || arg === "-f") {
      filePath = args[++i];
    } else if (arg === "--show-matches") {
      showMatches = true;
    } else if (arg === "--help" || arg === "-h") {
      printUsage();
      process.exit(0);
    } else {
      names.push(arg);
    }
  }

  let rawNames = names;
  if (filePath) {
    const content = readFileSync(resolve(filePath), "utf8");
    rawNames = content
      .split(/\r?\n|,/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  return { rawNames, showMatches };
}

function printUsage() {
  console.log(`Uso:
  node scripts/generate.mjs "Ana" "Bruno" "Carla" "Diego"
  node scripts/generate.mjs --file participantes.txt

Opções:
  -f, --file <caminho>  Lê os nomes de um arquivo (um por linha ou separados por vírgula)
  --show-matches        Exibe também quem tirou quem (por padrão fica oculto para evitar spoiler)
  -h, --help            Mostra esta ajuda`);
}

function shuffleCrypto(items) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(0, i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function generateUniqueCode(existing) {
  while (true) {
    let code = "";
    for (let i = 0; i < CODE_LENGTH; i++) {
      code += CODE_ALPHABET[randomInt(0, CODE_ALPHABET.length)];
    }
    if (!existing.has(code)) {
      existing.add(code);
      return code;
    }
  }
}

function padPayload(target) {
  const raw = Buffer.from(JSON.stringify({ target }), "utf8");
  const targetLen = Math.max(PADDED_BYTE_LENGTH, Math.ceil(raw.length / 64) * 64);
  if (raw.length >= targetLen) return raw;
  const pad = Buffer.alloc(targetLen - raw.length, 0x20); // espaços
  return Buffer.concat([raw, pad]);
}

function encryptEntry(code, target, lookupSalt) {
  const lookupId = pbkdf2Sync(code, lookupSalt, PBKDF2_ITERATIONS, 32, "sha256").toString("hex");
  const encSalt = randomBytes(16);
  const iv = randomBytes(12);
  const aesKey = pbkdf2Sync(code, encSalt, PBKDF2_ITERATIONS, 32, "sha256");

  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  const padded = padPayload(target);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const ciphertextWithTag = Buffer.concat([encrypted, authTag]);

  return {
    id: lookupId,
    salt: encSalt.toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: ciphertextWithTag.toString("base64"),
  };
}

async function verifyDraw(data, participants) {
  const lookupSalt = Buffer.from(data.lookupSalt, "base64");
  const giverToTarget = new Map();

  for (const p of participants) {
    const encoder = new TextEncoder();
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
    giverToTarget.set(p.name, payload.target);
  }

  // Verifica se forma exatamente 1 único ciclo (sem sub-ciclos)
  const visited = new Set();
  let current = participants[0].name;
  while (!visited.has(current)) {
    visited.add(current);
    current = giverToTarget.get(current);
  }
  if (visited.size !== participants.length || current !== participants[0].name) {
    throw new Error("Falha na verificação: o sorteio não formou um ciclo único!");
  }
}

async function main() {
  const { rawNames, showMatches } = parseArgs(process.argv);

  const cleaned = rawNames.map((n) => n.trim()).filter(Boolean);
  if (cleaned.length < 3) {
    console.error("Erro: informe pelo menos 3 participantes para garantir um sorteio sem ciclos curtos.");
    printUsage();
    process.exit(1);
  }

  const seen = new Set();
  for (const name of cleaned) {
    const key = name.toLowerCase();
    if (seen.has(key)) {
      console.error(`Erro: nome duplicado encontrado: "${name}".`);
      process.exit(1);
    }
    seen.add(key);
  }

  // Embaralha aleatoriamente e forma um único ciclo hamiltoniano: P[i] -> P[(i+1) % N]
  // Garante: ninguém se tira e não existem sub-ciclos (ex: A->B->A)
  const order = shuffleCrypto(cleaned);
  const usedCodes = new Set();

  const participants = order.map((name, idx) => ({
    name,
    target: order[(idx + 1) % order.length],
    code: generateUniqueCode(usedCodes),
  }));

  const lookupSalt = randomBytes(16);
  const encryptedEntries = shuffleCrypto(
    participants.map((p) => encryptEntry(p.code, p.target, lookupSalt))
  );

  const output = {
    version: 1,
    iterations: PBKDF2_ITERATIONS,
    lookupSalt: lookupSalt.toString("base64"),
    generatedAt: new Date().toISOString(),
    entries: encryptedEntries,
  };

  await verifyDraw(output, participants);
  writeFileSync(OUTPUT_PATH, JSON.stringify(output, null, 2) + "\n", "utf8");

  // Ordena alfabeticamente para exibir os códigos sem revelar a ordem do ciclo!
  const sortedForDisplay = [...participants].sort((a, b) =>
    a.name.localeCompare(b.name, "pt-BR")
  );

  console.log(`\n✅ Sorteio gerado e criptografado com sucesso em data.json (${participants.length} participantes).`);
  console.log("   Verificado: sem auto-sorteio, sem sub-ciclos (ciclo único completo).\n");
  console.log("Códigos de acesso para enviar a cada participante:");
  console.log("--------------------------------------------------");
  for (const p of sortedForDisplay) {
    if (showMatches) {
      console.log(`${p.name.padEnd(24)} -> ${p.code}   (tirou: ${p.target})`);
    } else {
      console.log(`${p.name.padEnd(24)} -> ${p.code}`);
    }
  }
  console.log("--------------------------------------------------\n");
}

main().catch((err) => {
  console.error("Erro:", err.message);
  process.exit(1);
});
