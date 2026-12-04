# Mis Finanzas v2: segura y a prueba de fallos

## Qué la protege
- **PIN de 6 dígitos + cifrado AES-256:** tus datos se guardan cifrados en el iPhone. Sin el PIN no se pueden leer, ni siquiera conectando el teléfono a un computador.
- **Bloqueo automático:** se bloquea sola si sales de la app más de 1 minuto.
- **Freno a intentos:** después de 5 PIN incorrectos hay que esperar, y la espera crece con cada intento fallido.
- **Doble copia:** cada cambio se guarda en dos lugares (IndexedDB y localStorage). Si uno se daña, usa el otro y repara el dañado solo.
- **Puntos de restauración:** guarda un punto cada día y otro antes de cada cambio grande, hasta 20. Si todo lo demás falla, se recupera desde ahí sin que tengas que hacer nada.
- **Datos raros:** si encuentra algo dañado o raro, lo corrige en vez de romperse.
- **Errores en pantalla:** si una pantalla falla, la app muestra opciones (Reintentar o Restaurar) y nunca se queda en blanco.
- **Sin dependencias externas:** no carga nada de internet ni usa servicios de terceros, y tus datos nunca salen del teléfono. Una política de seguridad (CSP) bloquea cualquier código ajeno.
- **Funciona sin internet:** aunque GitHub se caiga, la app sigue funcionando.
- **Pruebas antes de publicar:** cada vez que subes un cambio, GitHub corre 6 pruebas automáticas. **Si alguna falla, no se publica** y tu app sigue con la versión anterior, que sí funciona.

## Instalación (una sola vez)
1. Crea un repositorio en GitHub (por ejemplo `mis-finanzas`). Puede ser **privado** si tienes GitHub Pro; si no, déjalo público. Tus datos NO están en el repositorio, solo el código.
2. Sube TODO el contenido de esta carpeta, incluida la carpeta oculta `.github`:
   ```
   git init && git add . && git commit -m "Mis Finanzas v2"
   git branch -M main
   git remote add origin https://github.com/TU-USUARIO/mis-finanzas.git
   git push -u origin main
   ```
3. En GitHub ve a **Settings → Pages → Source** y elige **GitHub Actions**.
4. En la pestaña **Actions** verás "Probar y publicar". Cuando salga en verde, la app queda en `https://TU-USUARIO.github.io/mis-finanzas/`.
5. En el iPhone abre ese enlace en **Safari** → Compartir → **Agregar a pantalla de inicio**.
6. Ábrela desde el ícono y crea tu PIN.

## Lo único que te toca hacer
- **No olvides tu PIN.** Por seguridad no hay forma de recuperarlo.
- **Una vez por semana: Cuentas → Exportar copia cifrada**, y guárdala en iCloud Drive. La app te lo recuerda.
  Esa copia es tu seguro si pierdes o cambias el iPhone. Para recuperarla, en el teléfono nuevo toca "Tengo una copia de seguridad".

## Si algo raro pasa
En **Cuentas → Diagnóstico** ves el estado de las copias y los errores, sin montos ni nombres.

## Correr las pruebas en tu computador (opcional)
```
npm install
npx playwright install chromium
npm test
```
