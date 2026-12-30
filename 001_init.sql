CREATE TABLE admin(id int PRIMARY KEY CHECK(id=1), username text NOT NULL, hash text NOT NULL);
CREATE TABLE sessions(token text PRIMARY KEY, expires timestamptz NOT NULL);
CREATE TABLE settings(id int PRIMARY KEY CHECK(id=1), data jsonb NOT NULL);
CREATE TABLE records(id serial PRIMARY KEY, kind text NOT NULL CHECK(kind IN('category','item','event')),
 parent int REFERENCES records(id) ON DELETE CASCADE, data jsonb NOT NULL, position int NOT NULL DEFAULT 0, visible boolean NOT NULL DEFAULT true);
INSERT INTO settings VALUES(1,'{"name":"ZAYNX","bio":"[Texto provisional] Describe aquí quién eres.","phrase":"[Tu frase personal]","activities":"[Qué haces en Internet]","interests":"[Tus gustos e intereses]","skills":"[Tus habilidades]","creative":"[Tu trabajo creativo]","goals":"[Tus objetivos]","seoTitle":"ZAYNX","seoDescription":"Centro de identidad digital de ZAYNX"}');
INSERT INTO records(kind,data,position) VALUES
('category','{"title":"Redes sociales","description":"Dónde encontrarme","icon":"share"}',1),
('category','{"title":"Mis proyectos","description":"Lo que construyo","icon":"code"}',2),
('category','{"title":"Mis páginas web","description":"Mis sitios","icon":"globe"}',3),
('category','{"title":"Contacto","description":"Hablemos","icon":"mail"}',4);
