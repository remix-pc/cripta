create table if not exists paciente (id bigserial primary key, nome varchar(100), cpf varchar(1024), exame bytea);
create table if not exists nota (id bigserial primary key, autor varchar(100), texto varchar(1024));
