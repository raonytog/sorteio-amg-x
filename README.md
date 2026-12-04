# Amigo Secreto

Site estático (compatível com GitHub Pages) para revelação individual do Amigo Secreto usando códigos secretos de 6 caracteres.

## Como funciona

1. **Acesso por código secreto:** cada participante recebe um código único de 6 caracteres.
2. **Privacidade no GitHub Pages:** o arquivo `data.json` armazena apenas entradas criptografadas com **AES-256-GCM** e derivação **PBKDF2-SHA256** (200.000 iterações) — nenhum nome fica visível no código-fonte ou no repositório.
3. **Sorteio sem auto-sorteio e sem sub-ciclos:** o gerador cria um único ciclo completo aleatório (`P1 → P2 → ... → PN → P1`), garantindo que ninguém tire a si mesmo e evitando ciclos curtos (ex: `A ↔ B`).
4. **Tela limpa:** após validar o código, a segunda tela exibe **apenas** o nome da pessoa sorteada.

## Como gerar um novo sorteio

```bash
node scripts/generate.mjs "Nome 1" "Nome 2" "Nome 3" "Nome 4"
```

Ou a partir de um arquivo local (ignorado pelo Git):

```bash
node scripts/generate.mjs --file participantes.txt
```

O comando atualiza `data.json` e imprime no terminal apenas a relação `Participante -> Código de 6 caracteres` para envio individual.
