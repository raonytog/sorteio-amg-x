# Amigo Secreto

Site estático (compatível com GitHub Pages) para revelação individual do Amigo Secreto usando códigos secretos de 6 caracteres, restrição por família e painel de administrador criptografado.

## Como funciona

1. **Acesso por código secreto:** cada participante recebe um código único de 6 caracteres e vê **apenas** o nome da pessoa sorteada.
2. **Regras do sorteio:**
   - Ninguém tira a si mesmo.
   - Ninguém tira alguém da própria família.
   - Ciclo único completo (`P1 → P2 → ... → PN → P1`), evitando sub-ciclos curtos (ex.: `A ↔ B`).
3. **Privacidade no GitHub Pages:** o arquivo `data.json` armazena apenas dados criptografados com **AES-256-GCM** e **PBKDF2-SHA256** (200.000 iterações) — nenhum nome ou par fica legível no repositório ou no DevTools.
4. **Painel do Administrador (Owner):** protegido pela senha de administrador, permite ver os participantes por família, revelar/ocultar individualmente quem cada pessoa tirou (com ícone de olho) e refazer o sorteio direto pelo navegador (com download de `data.json` ou publicação via GitHub API).

## Como gerar um novo sorteio via terminal

```bash
node scripts/generate.mjs --file familias.json
```
