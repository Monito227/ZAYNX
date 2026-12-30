# ZAYNX (etapa 1)

## Local
Node 20+ y PostgreSQL. `npm install`, define las variables de `.env.example` en la terminal y ejecuta `npm start`.

## Despliegue
1. GitHub: crea un repositorio y sube el contenido de esta carpeta (con las carpetas `public` y `migrations`).
2. Base de datos: en Neon (neon.tech) crea un proyecto gratuito y copia la cadena de conexión (con `sslmode=require`). Alternativa: Render, New > Postgres, y usa la Internal Database URL en la misma región.
3. Render: New > Blueprint, conecta el repositorio. Se lee `render.yaml`.
4. Variables: `DATABASE_URL` (paso 2), `SETUP_KEY` (16+ caracteres aleatorios), `NODE_ENV=production`.
5. Abre `https://TU-APP.onrender.com/admin`, escribe la clave, usuario y contraseña (12+). El registro queda bloqueado. Después puedes borrar `SETUP_KEY`.
6. Las migraciones se aplican solas al arrancar. `/health` comprueba la base de datos.

## Límites gratuitos de Render
- La web se duerme tras 15 minutos sin tráfico y tarda cerca de un minuto en despertar.
- El disco es temporal (aquí no se guarda nada en él).
- Postgres gratuito de Render caduca a los 30 días (14 de gracia) y no tiene copias de seguridad. Por eso se recomienda Neon; revisa sus límites actuales.

## Panel
Categorías (redes, contacto, proyectos o las que crees), Publicaciones (sus elementos), Timeline y Página (textos, SEO, portada, favicon). "Publicado" controla la visibilidad.

## Imágenes
Se usan URL HTTPS de un alojamiento externo persistente. Aún no hay subida de archivos.

## Comprobación
Crea la cuenta; intenta crearla de nuevo (debe fallar); publica y oculta un elemento; abre los enlaces desde el móvil; reinicia el servicio y confirma que datos y sesión siguen.
