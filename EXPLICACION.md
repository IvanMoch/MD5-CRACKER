# Explicación de `cracker.cpp` fase por fase

Este documento describe, fase por fase, qué hace el programa `cracker.cpp`. Cada fase se explica desde **dos ángulos**:

- **Lógico**: qué problema resuelve la fase desde el punto de vista de la aplicación.
- **Técnico**: cómo lo implementa el código (estructuras, llamadas al sistema, sincronización).

---

## Visión general en una frase

El programa lee un archivo `users.txt` con líneas `usuario::hash_md5`, descubre por **fuerza bruta** la contraseña original de cada usuario probando todas las cadenas de `[a-zA-Z]` de longitud 1 a 4, y reparte ese trabajo entre N **hilos nativos** (POSIX o Windows) coordinados por **mutex**.

El flujo de alto nivel es:

```
argumentos -> cargar usuarios -> init mutex -> crear N hilos -> esperar (join) -> destruir mutex
                                                  |
                                                  v
                                       worker (en cada hilo):
                                          [lock cola] tomar tarea [unlock]
                                          crackear (trabajo pesado, sin lock)
                                          [lock salida] imprimir [unlock]
                                          repetir hasta cola vacía
```

---

## Fase 0 — Capa de portabilidad (antes del `main`)

### Lógico
La práctica exige que el mismo archivo fuente compile en POSIX (Linux/macOS/WSL) y en Windows usando el **API nativo** de cada SO (sin librerías cross-platform como `std::thread`). Para que la lógica del cracker no se llene de `#ifdef`, se crea una **capa de abstracción**: nombres neutros (`thread_t`, `mutex_t`, `MUTEX_LOCK`, ...) que apuntan a la implementación real del SO de turno.

### Técnico
El bloque `#ifdef _WIN32 ... #else ... #endif` (líneas 60–89) define:

| Nombre neutro      | POSIX                              | Windows                                |
|--------------------|------------------------------------|----------------------------------------|
| `thread_t`         | `pthread_t`                        | `HANDLE`                               |
| `mutex_t`          | `pthread_mutex_t`                  | `CRITICAL_SECTION`                     |
| `MUTEX_INIT(m)`    | `pthread_mutex_init(&m, nullptr)`  | `InitializeCriticalSection(&m)`        |
| `MUTEX_LOCK(m)`    | `pthread_mutex_lock(&m)`           | `EnterCriticalSection(&m)`             |
| `MUTEX_UNLOCK(m)`  | `pthread_mutex_unlock(&m)`         | `LeaveCriticalSection(&m)`             |
| `MUTEX_DESTROY(m)` | `pthread_mutex_destroy(&m)`        | `DeleteCriticalSection(&m)`            |
| `THREAD_FUNC`      | `void *`                           | `DWORD WINAPI`                         |
| `THREAD_RET`       | `nullptr`                          | `0`                                    |

La elección de `CRITICAL_SECTION` (no `Mutex` con kernel object) en Windows es deliberada: es **intra-proceso** y mucho más rápida.

---

## Fase 1 — Validación de argumentos (`main`, líneas 468–480)

### Lógico
El programa necesita dos datos: la **ruta del archivo de entrada** y la **cantidad de hilos**. Si el usuario invoca el programa mal, hay que rechazarlo antes de tocar nada del SO. El enunciado además prohíbe pedir datos por consola interactiva: todo viene por `argv`.

### Técnico
```cpp
if (argc != 3) { ... return 1; }
int n_hilos = std::atoi(argv[2]);
if (n_hilos < 1 || n_hilos > MAX_THREADS) { ... return 1; }
```

`MAX_THREADS = 6` es un `constexpr` que viene directo del enunciado. Mensajes de error van a `std::cerr` (no a `cout`) para no contaminar el flujo de salida útil del programa.

---

## Fase 2 — Carga del archivo de usuarios (`cargar_usuarios`, líneas 429–454)

### Lógico
El archivo `users.txt` trae una línea por usuario con el formato `usuario::hash_md5`. El cargador debe:
- ignorar líneas vacías o malformadas,
- aceptar finales de línea Windows (`\r\n`) cuando se corre en POSIX,
- respetar el tope **`MAX_USERS = 50`** del enunciado.

### Técnico
Se abre el archivo con `std::ifstream` y se itera con `std::getline`. Para cada línea:
1. Se elimina el `\r` final si existe (compatibilidad con archivos guardados en Windows).
2. Se busca el separador `"::"` con `linea.find`. Si no aparece, se descarta.
3. Se hace `linea.substr(0, pos)` para el usuario y `linea.substr(pos + 2)` para el hash.
4. Se valida que el usuario no esté vacío y que el hash mida **exactamente 32 caracteres** (longitud de un MD5 hex).
5. Se hace `g_users.push_back(std::move(u))`.

El resultado queda en la **variable global** `g_users` (un `std::vector<User>`). Es global a propósito: los hilos worker la necesitan visible sin recibirla como parámetro (la firma de `pthread_create` / `CreateThread` solo permite un `void*`).

Si tras leer el archivo `n_hilos > g_users.size()`, se recorta `n_hilos` al número de usuarios — no tiene sentido crear hilos ociosos.

---

## Fase 3 — Inicialización de los mutex (`main`, líneas 495–496)

### Lógico
Antes de que cualquier hilo pueda tomar un `LOCK`, los mutex deben estar inicializados. Hacerlo después de crear los hilos sería una carrera segura (un hilo podría intentar bloquear un mutex aún sin inicializar).

### Técnico
```cpp
MUTEX_INIT(g_mutex_cola);
MUTEX_INIT(g_mutex_salida);
```

Hay **dos mutex distintos** porque protegen **dos recursos distintos**:

| Mutex             | Recurso protegido         | Por qué importa                                            |
|-------------------|---------------------------|------------------------------------------------------------|
| `g_mutex_cola`    | `g_next_idx` (el índice de la cola) | Sin él, dos hilos pueden leer el mismo índice y crackear al mismo usuario dos veces. |
| `g_mutex_salida`  | `std::cout`               | Sin él, dos hilos pueden intercalar caracteres y producir salida corrupta. |

Usar **un solo mutex grande** sería incorrecto en otro sentido: serializaría también el trabajo pesado (millones de MD5) y el programa dejaría de ser paralelo.

---

## Fase 4 — Creación de los hilos (`main`, líneas 503–545)

### Lógico
Aquí es donde el programa pasa de **secuencial** a **paralelo**. Se crean `n_hilos` hilos que ejecutan la función `worker`. Cada uno empezará compitiendo (de forma coordinada) por las tareas de la cola.

### Técnico
Dos ramas según el SO:

**POSIX:**
```cpp
pthread_attr_t attr;
pthread_attr_init(&attr);
for (int i = 0; i < n_hilos; ++i) {
    pthread_create(&hilos[i], &attr, worker, nullptr);
}
```
- `pthread_attr_t` lleva atributos por defecto (pila, scheduling, joinable).
- `worker` tiene firma `void *(void *)`.

**Windows:**
```cpp
for (int i = 0; i < n_hilos; ++i) {
    hilos[i] = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
}
```
- Atributos de seguridad por defecto, pila por defecto, sin flags especiales.
- `worker` tiene firma `DWORD WINAPI (LPVOID)`.

El contenedor de hilos es un `std::vector<thread_t>` de tamaño exacto `n_hilos`.

---

## Fase 5 — El worker: lo que ejecuta cada hilo (`worker`, líneas 384–419)

Esta es la fase **más importante** del programa y se compone de tres sub-fases que se repiten en bucle.

### Lógico
Cada hilo aplica el patrón **productor-consumidor simplificado**:
- El "productor" es `main`, que ya llenó `g_users` antes de arrancar a los workers.
- Los "consumidores" son los workers: cada uno toma una tarea, la procesa, imprime el resultado, y vuelve a pedir otra. Cuando la cola se vacía, el hilo termina.

Esto es un **pool de trabajadores** con balanceo automático: si un usuario tiene contraseña corta y se resuelve rápido, el worker que lo agarró vuelve a la cola enseguida; si otro usuario es difícil, su worker se queda en él pero los demás siguen avanzando.

### Sub-fase 5.a — Sección crítica 1: tomar una tarea

**Lógico:** entre todos los hilos solo uno puede leer-y-incrementar el índice `g_next_idx` a la vez. Si dos hilos leen el mismo valor, ambos trabajan sobre el mismo usuario.

**Técnico:**
```cpp
MUTEX_LOCK(g_mutex_cola);
if (g_next_idx >= static_cast<int>(g_users.size())) {
    MUTEX_UNLOCK(g_mutex_cola);
    break;             // no queda trabajo, el hilo sale del bucle
}
idx = g_next_idx++;    // lectura + post-incremento, ambos protegidos
MUTEX_UNLOCK(g_mutex_cola);
```
La condición de salida (`break`) está dentro del lock, pero **suelta el mutex antes de salir** del bucle — si no lo hiciera, los otros hilos quedarían bloqueados.

### Sub-fase 5.b — Trabajo pesado: crackear (fuera de cualquier mutex)

**Lógico:** una vez que el worker tiene un `idx` propio, se lanza a probar combinaciones de contraseña. Esto puede durar millones de operaciones MD5. **Mantener el mutex aquí adentro convertiría el programa en secuencial**: ningún otro hilo podría avanzar.

**Técnico:**
```cpp
crackear(g_users[idx].hash, g_users[idx].password);
```
- `g_users[idx].hash` se lee (lectura concurrente segura porque el vector no se modifica estructuralmente).
- `g_users[idx].password` se **escribe**, pero como cada worker tiene un `idx` distinto (gracias al mutex de la cola), no hay carrera sobre el mismo elemento.

### Sub-fase 5.c — Sección crítica 2: imprimir el resultado

**Lógico:** la salida estándar es un recurso compartido. Si dos hilos hacen `cout << ...` simultáneamente, los caracteres pueden intercalarse y producir líneas como `migmariauel\taaa\tVAkA\n`. El enunciado pide proteger esta zona explícitamente.

**Técnico:**
```cpp
MUTEX_LOCK(g_mutex_salida);
std::cout << g_users[idx].user << '\t' << g_users[idx].password << '\n';
std::cout.flush();
MUTEX_UNLOCK(g_mutex_salida);
```
El `flush()` fuerza el volcado por si la salida está redirigida a archivo.

---

## Fase 6 — Cracking (sub-rutina llamada desde el worker)

### Fase 6.a — `crackear` (líneas 364–369)

**Lógico:** prueba longitudes 1, 2, 3 y 4 en ese orden, devolviendo en cuanto encuentra. Si ninguna funciona, marca `"(no_encontrada)"`.

**Técnico:**
```cpp
for (int len = 1; len <= MAX_PASS_LEN; ++len) {
    if (probar_longitud(hash_obj, len, salida)) return;
}
salida = "(no_encontrada)";
```

### Fase 6.b — `probar_longitud` (líneas 336–360)

**Lógico:** para una longitud fija L, prueba **todas** las cadenas posibles de [a-zA-Z]. Hay `52^L` combinaciones. La idea matemática es ver cada combinación como un número `n` en base 52, donde cada dígito indexa la posición correspondiente del alfabeto.

**Técnico:**
```cpp
long long total = 1;
for (int i = 0; i < len; ++i) total *= ALPHABET_SIZE;   // total = 52^len

for (long long n = 0; n < total; ++n) {
    long long v = n;
    for (int i = 0; i < len; ++i) {
        candidato[i] = ALPHABET[v % ALPHABET_SIZE];
        v /= ALPHABET_SIZE;
    }
    md5::hex_of(candidato, size_t(len), hash);
    if (std::strcmp(hash, hash_obj.c_str()) == 0) {
        salida.assign(candidato, size_t(len));
        return true;
    }
}
return false;
```

| L | Combinaciones |
|---|---------------|
| 1 | 52            |
| 2 | 2.704         |
| 3 | 140.608       |
| 4 | 7.311.616     |

Esta función es **pura** (no toca estado global ni mutex), por eso puede ejecutarse en paralelo sin coordinación adicional.

### Fase 6.c — `md5::hex_of` y compañía (líneas 125–283)

**Lógico:** para comparar contra el hash del archivo necesitamos saber el MD5 del candidato actual. Como el enunciado no permite OpenSSL, MD5 está implementado **inline** siguiendo el RFC 1321.

**Técnico:** ciclo estándar de tres pasos:
1. `init(ctx)`: pone las 4 palabras del estado en sus constantes iniciales (`0x67452301`, `0xefcdab89`, ...).
2. `update(ctx, data, len)`: acumula bytes en `ctx.buffer`; cuando completa un bloque de 64 bytes, llama a `transform`. Mantiene `ctx.count` (bits totales) para el padding final.
3. `finalize(ctx, digest)`: aplica el padding del RFC (un bit `1` + ceros + longitud en bits little-endian de 8 bytes) y vuelca los 16 bytes del estado.

`transform` (líneas 155–202) ejecuta las **4 rondas de 16 operaciones** del algoritmo:
- Ronda 1 usa la función no-lineal `F = (X∧Y) ∨ (¬X∧Z)` → macro `FF`.
- Ronda 2 usa `G`, macro `GG`.
- Ronda 3 usa `H = X⊕Y⊕Z`, macro `HH`.
- Ronda 4 usa `I`, macro `II`.

Cada operación rota los 4 registros A/B/C/D en orden cíclico, suma una palabra del bloque, una constante mágica derivada de `seno(i)`, y aplica una rotación circular de bits.

Finalmente `hex_of` convierte los 16 bytes del digest en una cadena hex de 32 caracteres (cada byte → dos dígitos hex).

---

## Fase 7 — Espera (join) y limpieza (`main`, líneas 521–552)

### Lógico
`main` no debe retornar mientras existan hilos vivos: dejaría el proceso con hilos huérfanos. Por eso espera a que cada uno termine antes de continuar. Después libera los mutex.

### Técnico

**POSIX:**
```cpp
for (int i = 0; i < n_hilos; ++i) pthread_join(hilos[i], nullptr);
pthread_attr_destroy(&attr);
```
`pthread_join` bloquea hasta que el hilo i termine y libera sus recursos.

**Windows:**
```cpp
WaitForMultipleObjects(n_hilos, hilos.data(), TRUE, INFINITE);
for (int i = 0; i < n_hilos; ++i) CloseHandle(hilos[i]);
```
`WaitForMultipleObjects` con `bWaitAll=TRUE` bloquea hasta que **todos** los handles estén señalizados (es decir, todos los hilos terminaron). `CloseHandle` libera el kernel object asociado a cada hilo.

**Limpieza final** (común a ambos):
```cpp
MUTEX_DESTROY(g_mutex_cola);
MUTEX_DESTROY(g_mutex_salida);
return 0;
```
Aunque el SO también liberaría estos recursos al terminar el proceso, destruirlos explícitamente es buena práctica y evita falsos positivos en herramientas de análisis de fugas.

---

## Resumen del modelo de concurrencia

| Recurso compartido      | Modo de acceso                      | Protección                |
|-------------------------|-------------------------------------|---------------------------|
| `g_users` (estructura del vector) | Solo lectura tras `cargar_usuarios`     | Ninguna (es read-only)    |
| `g_users[idx].password` | Escritura por **un único** worker a la vez | El propio reparto por `idx` (cada idx pertenece a un solo worker) |
| `g_next_idx`            | Lectura + escritura concurrente     | `g_mutex_cola`            |
| `std::cout`             | Escritura concurrente               | `g_mutex_salida`          |
| Estado del MD5 (`md5::Context`) | Variable local en pila por hilo | Ninguna (cada hilo tiene la suya) |

El programa cumple con todas las restricciones del enunciado: hilos nativos, máximo 6 simultáneos, máximo 50 usuarios, contraseñas de máximo 4 caracteres en `[a-zA-Z]`, sincronización con mutex sobre el archivo/salida, y un único archivo fuente que compila en POSIX y Windows.
