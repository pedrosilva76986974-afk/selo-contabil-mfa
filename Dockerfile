# Imagem do protótipo. Usa o Node 24, que já traz o módulo node:sqlite (sem compilação nativa).
FROM node:24-bookworm-slim

WORKDIR /app
ENV NODE_ENV=production

# Instala só as dependências de produção, em uma camada separada para acelerar as próximas builds.
COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src
COPY public ./public
COPY scripts ./scripts

# O banco e as credenciais de teste ficam em /app/dados, que o compose monta na pasta do projeto.
RUN mkdir -p /app/dados && chown -R node:node /app
USER node

ENV PORTA=3000 \
    COFRE_BANCO=/app/dados/cofre.db \
    COFRE_CREDENCIAIS=/app/dados/contas-teste.local.md \
    COFRE_CREDENCIAIS_FICTICIAS=/app/dados/contas-ficticias.local.md

EXPOSE 3000

# Cria as contas de teste na primeira vez (se o banco estiver vazio) e sobe o servidor.
CMD ["sh", "-c", "node scripts/semear.js && node src/servidor.js"]
