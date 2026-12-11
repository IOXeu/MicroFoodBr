# MicroFoodBR

Plataforma para pequenos negócios de comida terem a própria loja e cardápio online, com pedidos pelo WhatsApp, pagamento por Pix e cartão, QR code nas mesas e impressão de cupom.

- **Endereço em uso:** https://microfoodbr.martinesfamilia.workers.dev/ (o Worker é o endereço a usar)
- **Repositório:** https://github.com/IOXeu/MicroFoodBr
- **Plano do lojista:** 7 dias grátis, depois assinatura de R$ 47/mês pelo checkout do Mercado Pago

> O endereço https://microfoodbr.pages.dev/ também existe, mas o cadastro dá erro 405 nele. Use sempre o endereço do Worker.

## Como funciona

1. O lojista se cadastra com e-mail e senha (mínimo de 6 caracteres) e já entra no painel, com 7 dias grátis.
2. Em **Montar minha loja** ele escolhe o tipo de comida, uma estrutura (6 opções) e um estilo (8 opções), preenche WhatsApp, CEP, tempo de entrega, dias e horários de atendimento. Esses campos são livres, preenchidos pelo próprio lojista.
3. Em **Meu cardápio** ele cadastra os produtos. Quem monta o cardápio é o lojista, não existe cardápio fixo.
4. O cliente abre a página pública da loja, monta o pedido e escolhe como pagar. O lojista recebe o pedido no painel, já sabendo como foi pago.

## Regras do produto

- **Fotos:** cada produto tem uma foto só. Limite de 32 fotos por loja e 12 trocas por mês. As fotos ficam guardadas no banco D1 (não no R2).
- **Categoria do produto:** a lista de categorias depende do tipo de loja. Há sempre a opção "Outra (digitar)", para o lojista escrever a dele.
- **Pagamento dos pedidos:** só Pix e cartão, nunca boleto. O dinheiro cai direto com o lojista.
  - **Mercado Pago:** cada lojista conecta a própria conta (OAuth).
  - **Pix direto:** com a chave Pix do lojista, para quem não usa o Mercado Pago. O app não sabe sozinho que o Pix chegou, então o lojista confere no banco e toca em "Recebi".
  - **Na entrega:** dinheiro, cartão ou Pix.
  - **Na mesa:** pelo app ou no balcão.
- **Senha esquecida:** resolvida pelo WhatsApp, com o administrador trocando a senha pelo painel de admin. Não há recuperação automática por e-mail.
- **Fora do escopo:** entregador (motoca) e fornecedores. O foco é só o lojista.
- **Endereço da loja (slug):** de 3 a 30 letras minúsculas, números e hífen. Alguns nomes são reservados (admin, api, painel e outros).

## Funções do painel do lojista

| Tela | Para que serve |
|---|---|
| Minha loja | Dados da loja, tipo de comida, estrutura, estilo e capa |
| Meu cardápio | Produtos, preços, categorias e fotos |
| Pedidos | Pedidos recebidos, status e confirmação de pagamento |
| Caixa | Vendas lançadas no balcão ou pelo WhatsApp |
| Vendas | Resumo de vendas por período |
| Pagamento | Conexão com o Mercado Pago e chave Pix |
| Mesas | Número de mesas e QR codes para imprimir |
| Impressora | Configuração e glossário para impressora térmica de cupom |
| Cupom | Modelo do cupom impresso |

## Tecnologias

- **Cloudflare Worker** (`worker.js`): a API e o servidor das páginas.
- **Cloudflare D1** (SQLite): o banco de dados. O desenho das tabelas está em `schema.sql`.
- **Páginas estáticas** na pasta `public`, servidas pelo próprio Worker.
- **Mercado Pago:** assinatura do lojista, pagamento dos pedidos e conexão OAuth.
- **Publicação:** o Worker compila a partir do GitHub (branch `main`, comando `npx wrangler deploy`).

## Estrutura do repositório

```
worker.js              API e servidor das páginas
schema.sql             Tabelas do banco D1
public/
  index.html           Página principal (cadastro, modelos, suporte)
  loja/                Página pública da loja (index.html, temas.css)
  painel/              Painel do lojista
  mural/               Mural
  pagamento/           Páginas de pagamento
  img/                 Imagens, incluindo as capas em img/capas
```

> A pasta `api` com `pg` é uma versão antiga e não é usada. A versão em uso é o `worker.js`.

## Segredos do Worker

Ficam configurados no painel da Cloudflare, nunca no GitHub. Os nomes são estes, com maiúsculas e minúsculas exatamente assim:

`Access_Token`, `ADMIN_TOKEN`, `Client_ID`, `Client_Secret`, `MP_WEBHOOK_SECRET`, `Public_Key`, `SESSION_SECRET`

O banco D1 entra no Worker pelo nome `DB`, e as páginas pelo nome `ASSETS`.

## Como publicar uma mudança

1. No GitHub, abra a pasta do arquivo e clique em **Add file** e depois em **Upload files**.
2. Arraste o arquivo novo, com o mesmo nome do antigo, e clique em **Commit changes**.
3. Espere cerca de 2 minutos para a Cloudflare publicar.
4. No navegador, aperte **Ctrl+F5** para recarregar sem usar a versão guardada.

## Atenção

- Quando o `worker.js` precisa de uma coluna nova no banco, ele a cria sozinho na primeira vez (funções `ensure...Schema`). Mesmo assim, confira o `schema.sql` antes de mexer em tabelas.
- Troque o arquivo inteiro, sem remendos, e confirme que o arquivo do GitHub é o mais novo antes de substituí-lo.
