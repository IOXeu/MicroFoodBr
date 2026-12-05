# MICROFOODBR — CATÁLOGO MESTRE

> Documento oficial e permanente do projeto.
> Nada aqui altera o código da home ou da vitrine de demonstração.
> A home e a vitrine são obras aprovadas: NÃO MEXER.

## REGRA DE OURO

- A página inicial (index.html) e a vitrine de demonstração estão aprovadas e são intocáveis.
- Este catálogo é a fonte da verdade para nichos, estilos, lojistas, motocas e fornecedores.
- Toda vez que um nicho ou estilo for criado, atualize este arquivo.

## 1. SETOR LOJISTAS

### Como funciona
- O lojista escolhe o nicho e, dentro dele, 1 dos 3 estilos completos.
- Cada estilo define: capa, paleta de cores, selo/emblema, fontes e clima da loja.
- A troca de estilo muda a identidade inteira da loja (ex.: de Corinthians para São Paulo), sem perder os produtos.

### Ordem de construção do lojista (atualizada em 04/12/2026)

1. Cadastro com senha, login e painel "Montar minha loja" (dados da loja + modelo provisório entre os 4 estilos da vitrine). **Feito.**
2. Cardápio: o lojista cadastra, edita, pausa e exclui produtos. **Feito.**
3. Página pública da loja (`/l/<link-da-loja>`): o cliente vê o cardápio, monta o pedido e avisa a loja pelo WhatsApp; o pedido fica gravado no sistema. **Feito.**
4. Pedidos e caixa: lista de pedidos com status e pagamento, frente de caixa (balcão e WhatsApp) e resumo de vendas por dia, 7 e 30 dias. **Feito.** Sem nota fiscal: é só controle de vendas.
5. Fotos dos produtos (limite de 20 imagens por loja).
6. Modelos definitivos: 6 modelos de estrutura (layout e comportamento das fotos), com os estilos de cada nicho como cor, fonte e selo por cima.
7. Bloqueio da loja pública e do painel quando o teste ou a assinatura vencerem.

### Nichos e estilos (3 por nicho)

| Nicho | Estilo 1 | Estilo 2 | Estilo 3 | Status |
|---|---|---|---|---|
| Hot dog | Feliz | Noite | Chapeuzinho Vermelho | Definido |
| Pizza | Cantina | Noite Italiana | Forno de Barro | Definido |
| Açaí | Tropical | Noite Neon | Frutinha | Definido |
| Marmita | Vó da Vila | Marmita Fit | Almoço da Vila | Definido |
| Doceria | Doce Afeto | Festa Rosa | Chocolateria | Definido |
| Lanches | Burger Clube | Noite do Lanche | Food Truck | Definido |
| Sorveteria | Gelato | Sorvete de Verão | Casquinha | Definido |
| Restaurante | A DEFINIR | A DEFINIR | A DEFINIR | Pendente |
| Salgados | A DEFINIR | A DEFINIR | A DEFINIR | Pendente |

### Pendências de nichos
- Recuperar a lista completa de nichos que fizemos na conversa original.
- Adicionar os nichos que faltarem (ex.: restaurantes, salgados, cafeterias, etc.).
- Para cada nicho novo, definir os 3 estilos.

## 2. SETOR MOTOCAS (ENTREGADORES)

> **FORA DO ESCOPO (decisão de 04/12/2026).** O foco do projeto é apenas o lojista. As telas e textos abaixo ficam guardados só como ideia, sem previsão de construção.

### Posição na plataforma
- O motoca é o DESTAQUE da plataforma: o motor da entrega.
- Sem o motoca, o pedido não chega. Ele tem prioridade visual e funcional.

### Por que ele existe
- Levar o pedido da loja até a porta do cliente.
- Substituir a dependência de grupos de WhatsApp e "indicados de amigo".

### O que ele ganha no app
- Cadastrar CEP-base e raio de atendimento.
- Definir taxa até 5 km e valor por km extra.
- Ver corridas de lojas próximas em um só lugar.
- Registrar gasolina e custos.
- Acompanhar ganho e despesa (lucro real).

### Funcionalidades
- Perfil do entregador.
- Corridas disponíveis por região.
- Calculadora de entrega.
- Registro de gasolina e custos.
- Resumo de ganhos e despesas.

## 3. SETOR FORNECEDORES

> **FORA DO ESCOPO (decisão de 04/12/2026).** Sem fornecedores por enquanto. O foco é apenas o lojista.

### Posição na plataforma
- O fornecedor fica PERTO do lojista, sem roubar a cena do motoca.
- Ele abastece a loja: produtos, insumos e mercadorias.

### Por que ele existe
- Dar ao lojista um canal direto para pedir orçamento.
- Dar ao fornecedor visibilidade para quem já vende comida.

### O que ele ganha no app
- Catálogo próprio de produtos.
- Pedido mínimo e regiões atendidas.
- Recebimento de pedidos de orçamento dos lojistas.
- Página pública com sua marca.

### Funcionalidades
- Cadastro do fornecedor.
- Catálogo de produtos.
- Pedido mínimo e regiões.
- Página pública.
- Orçamento via WhatsApp.

## 4. OFERTA COMERCIAL (FIXA)

- Teste: 7 dias grátis.
- Assinatura: R$ 47,00 por 30 dias.
- Sem fidelidade, cancele quando quiser.
- Liberação de acesso somente pelo webhook do Mercado Pago.

## 5. O QUE NÃO MEXER

> Atualização de 04/12/2026: a pedido do dono do projeto, o formulário de cadastro ganhou senha e telefone com DDD, a home ganhou o link "Entrar" e as fotos agora ficam em `public/img`. A regra de cuidado continua valendo para o resto.

- index.html (home) — obra aprovada.
- Vitrine de demonstração na home — obra aprovada.
- Formulário de cadastro e fluxo Mercado Pago — já validados.
