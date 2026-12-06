# PoC de segurança web: SQL Injection, XSS e CSRF

Aplicação didática em Node.js e Express que demonstra, na prática, três vulnerabilidades clássicas da OWASP e explica como corrigir cada uma.

> **Aviso: uso apenas educacional.** Esta aplicação é vulnerável de propósito. Rode somente na sua máquina (`localhost`), nunca a publique em um servidor e não use as técnicas mostradas aqui contra sistemas de terceiros sem autorização por escrito. Para praticar exploração em ambiente controlado, use projetos feitos para isso, como o [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) e o [OWASP NodeGoat](https://github.com/OWASP/NodeGoat).

## Sobre

O projeto é uma prova de conceito (PoC) com login, área restrita, mural de posts e uma tela de exclusão de conta. Cada uma dessas telas traz uma falha intencional e, na própria página, um passo a passo de como reproduzi-la. Na raiz há ainda uma página HTML que faz o papel do "site malicioso" no ataque de CSRF.

Os dados ficam em memória (não há banco de dados): os usuários de teste estão definidos em `Seguro/server.js` e aparecem na tela de login, e os posts somem quando o servidor é reiniciado.

**Sobre o nome da pasta:** apesar de se chamar `Seguro/`, ela contém a versão **vulnerável** da aplicação. As correções estão descritas neste README (seção "Como corrigir") e ainda não foram implementadas em código.

## Vulnerabilidades demonstradas

### 1. SQL Injection (simulada)

**Onde:** `POST /login`.

**O que acontece:** em uma aplicação real, o login montaria a consulta concatenando o que o usuário digitou, algo como:

```sql
SELECT * FROM users WHERE username = '<usuário>' AND password = '<senha>'
```

Se o usuário digitar `' OR '1'='1--`, a condição vira sempre verdadeira e o restante da consulta (a checagem de senha) é comentado. O atacante entra sem saber a senha.

Como a PoC não tem banco, o servidor simula esse comportamento: quando o campo usuário recebe `' OR '1'='1--` ou `' OR 1=1 --`, a sessão é aberta como `admin`, com qualquer senha.

**Como reproduzir:** na tela de login, use o payload acima no campo **Usuário** e qualquer valor na senha.

### 2. XSS armazenado (Stored Cross-Site Scripting)

**Onde:** `POST /add-post` grava o conteúdo e `GET /posts` exibe.

**O que acontece:** o conteúdo do post é salvo sem tratamento e renderizado no template com `<%- post.content %>`, a tag do EJS que **não escapa** HTML. Qualquer `<script>` publicado é executado no navegador de todos que abrirem a página de posts.

**Como reproduzir:** publique um post com:

```html
<script>alert('XSS Ativo! Seu cookie: ' + document.cookie);</script>
```

Observação: o cookie de sessão do `express-session` é `HttpOnly` por padrão, então ele não aparece no `document.cookie`. Isso mostra como uma configuração correta de cookie limita o estrago de um XSS, mesmo sem impedir a execução do script.

### 3. CSRF (Cross-Site Request Forgery)

**Onde:** `POST /delete-account-action`.

**O que acontece:** a rota que "exclui" a conta só confere se existe uma sessão ativa. Ela não pede nenhum token, então qualquer site pode disparar essa requisição usando a sessão de quem está logado.

O arquivo `index.html` da raiz simula o site do atacante: ele tem um formulário oculto apontando para `http://localhost:3000/delete-account-action` e o envia sozinho pelo `onerror` de uma imagem. Na PoC, a "exclusão" encerra a sessão do usuário.

**Como reproduzir:**

1. Faça login na aplicação.
2. Abra o `index.html` da raiz no mesmo navegador.
3. Volte à aplicação: a sessão foi encerrada sem que você clicasse em nada.

Navegadores atuais tratam cookies sem o atributo `SameSite` como `Lax`, o que pode bloquear o envio do cookie nesse POST entre sites. Se o ataque não funcionar no seu navegador, é justamente essa defesa agindo.

## Como corrigir

| Vulnerabilidade | Correção principal | Camadas extras |
| --- | --- | --- |
| SQL Injection | Consultas parametrizadas (prepared statements) ou um ORM, nunca concatenar entrada do usuário na SQL | Validar a entrada, guardar senhas com hash (`bcrypt`/`argon2`) e usar um usuário de banco com o mínimo de permissões |
| XSS | Trocar `<%- %>` por `<%= %>`, que escapa o HTML na saída | Se for preciso aceitar HTML, sanitizar com uma biblioteca (`sanitize-html`, `DOMPurify`); definir Content Security Policy (por exemplo com `helmet`); manter cookies `HttpOnly` |
| CSRF | Token CSRF por sessão em todo formulário que altera estado, validado no servidor | Cookie de sessão com `SameSite=Strict` ou `Lax`, checagem do cabeçalho `Origin`/`Referer` e confirmação de senha em ações destrutivas |

Outros pontos que uma versão de produção precisaria tratar: segredo da sessão lido de variável de ambiente, cookie com `secure: true` atrás de HTTPS e senhas nunca guardadas em texto puro.

## Acesso de teste

Usuários fictícios da PoC (definidos em `Seguro/server.js`):

| Usuário | Senha |
| --- | --- |
| `admin` | `123` |
| `user` | `userpass` |

## Rotas

| Método | Rota | Autenticação | O que faz |
| --- | --- | --- | --- |
| GET | `/` | Não | Redireciona para `/login` |
| GET | `/login` | Não | Tela de login com a demonstração de SQL Injection |
| POST | `/login` | Não | Autentica (vulnerável a SQL Injection simulada) |
| GET | `/dashboard` | Sim | Área restrita com links para as demonstrações |
| GET | `/posts` | Sim | Lista os posts sem escapar o HTML (XSS) |
| GET | `/add-post` | Sim | Formulário de novo post |
| POST | `/add-post` | Sim | Grava o post sem sanitização |
| GET | `/delete-account` | Sim | Tela de exclusão de conta com a explicação de CSRF |
| POST | `/delete-account-action` | Sim | "Exclui" a conta (encerra a sessão) sem token CSRF |
| GET | `/logout` | Não | Encerra a sessão |

## Tecnologias

- Node.js
- Express 4
- EJS (templates)
- express-session (sessão em memória)
- body-parser
- HTML e CSS

## Como rodar

Pré-requisito: Node.js instalado.

```bash
cd Seguro
npm install
npm start
```

Acesse `http://localhost:3000`. Para a demonstração de CSRF, abra o `index.html` da raiz no navegador depois de fazer login.

## Estrutura de pastas

```
.
├── index.html            # Página do "site malicioso" usada no ataque de CSRF
└── Seguro/               # Aplicação vulnerável (apesar do nome)
    ├── server.js         # Servidor Express, rotas e dados em memória
    ├── public/style.css  # Estilos
    └── views/            # Templates EJS (login, dashboard, posts, add-post, delete-account)
```

## Autor

**Jhonathan Henrique**

- Site: [jhonathanhenrique.com.br](https://jhonathanhenrique.com.br)
- LinkedIn: [linkedin.com/in/jhonathannhenrique](https://www.linkedin.com/in/jhonathannhenrique/)
