create table if not exists paciente (id bigserial primary key, nome varchar(100), cpf varchar(1024), exame bytea,
    end_cidade varchar(100), end_rua varchar(1024));
create table if not exists contato (paciente bigint references paciente (id), paciente_key int, tipo varchar(20),
    valor varchar(1024));
create table if not exists nota (id bigserial primary key, autor varchar(100), texto varchar(1024));
