# Portal do Assinante

## Como rodar no VS Code

1. Extraia a pasta `iptv-portal` e abra no VS Code: **Arquivo > Abrir Pasta**.
2. Abra o terminal: **Terminal > Novo Terminal**.
3. Instale as dependências (só na primeira vez):

   ```
   pip install -r requirements.txt
   ```

4. Configure as variáveis de ambiente. No Windows (PowerShell):

   ```
   $env:SECRET_KEY="troque-por-um-texto-longo-e-aleatorio"
   $env:TELEGRAM_TOKEN="token-do-seu-bot"
   $env:TELEGRAM_CHAT_ID="seu-chat-id"
   ```

   No Mac ou Linux, use `export` no lugar de `$env:`.
   A `SECRET_KEY` é obrigatória. Sem o token do Telegram o sistema funciona, mas os avisos não são enviados.

5. Crie seu login de administrador (só uma vez):

   ```
   flask --app app criar-admin
   ```

6. Rode o sistema:

   ```
   flask --app app run
   ```

7. Abra no navegador:
   - Cliente: http://127.0.0.1:5000
   - Administrador: http://127.0.0.1:5000/admin/login

## Testar no celular ou tablet

Na mesma rede Wi-Fi, rode com `flask --app app run --host 0.0.0.0` e acesse pelo endereço IP do seu computador, que aparece no terminal.

## Arquivos gerados automaticamente

- `portal.db`: banco de dados com clientes, faturas e administrador.
- `uploads/`: comprovantes enviados pelos clientes.

Não apague esses arquivos se quiser manter os dados.
