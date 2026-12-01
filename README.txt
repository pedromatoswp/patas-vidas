PATAS & VIDA - SISTEMA DE CLÍNICA VETERINÁRIA (SAEP)

Como executar:
1) Instale Python 3.10 ou superior.
2) Abra o terminal na pasta sistema.
3) Execute: python -m pip install -r requirements.txt
4) Execute: python app.py
5) Abra no navegador: http://127.0.0.1:5000

Login inicial (dados fictícios):
Usuário: admin     | Senha: Admin123!
Usuário: recepcao  | Senha: Recepcao123!
Usuário: vet       | Senha: Vet123!

A sessão expira automaticamente após 15 minutos de inatividade.

O banco clinica.db é criado automaticamente na primeira execução.
O arquivo cpf.key guarda a chave Fernet do CPF e não deve ser apagado.
O arquivo secret.key guarda a chave da sessão Flask.
O script saep_db.sql cria e popula o banco com dados fictícios.

Usuário	Senha
teste_admin	QFbL4n-kDBu4AJZ1
teste_recepcao	FmM51FLELQSbyr_2
teste_veterinario	lM3LQY6SJhbtgRe0
