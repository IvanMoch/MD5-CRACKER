// =============================================================================
//  Laboratorio 3 - Hilos en POSIX/Windows
//  Crackeador de MD5 multiplataforma (C++).
// =============================================================================
//
//  ARQUITECTURA GENERAL
//  --------------------
//  El programa lee un archivo "users.txt" con lineas en formato
//      usuario::hash_md5
//  y descubre la contrasena original de cada usuario probando por fuerza
//  bruta TODAS las combinaciones de letras [a-zA-Z] de longitudes 1 a 4,
//  comparando el MD5 de cada candidato contra el hash leido.
//
//  Para repartir el trabajo entre los N hilos que el usuario pida (1..6),
//  se usa el patron PRODUCTOR-CONSUMIDOR simplificado: el "productor" es
//  main() que llena un vector global con los usuarios; los "consumidores"
//  son los N hilos worker que toman tareas de a una desde un indice
//  compartido (cola FIFO implicita). Cada acceso a estructuras compartidas
//  (el indice de la cola y la salida estandar) se protege con un MUTEX.
//
//  PORTABILIDAD
//  ------------
//  Aunque el codigo es C++, los HILOS y los MUTEX usan el API NATIVO del
//  sistema operativo: pthread en POSIX y Windows API en Windows. NO se
//  usa std::thread ni std::mutex porque el enunciado lo prohibe: "deben
//  crearse manualmente las nativas que proporciona el API del SO". La
//  conmutacion entre ambos mundos se hace con #ifdef _WIN32 + macros.
//
//  COMPILACION
//  -----------
//      Linux/macOS/WSL:  g++ -O2 -std=c++17 cracker.cpp -lpthread -o cracker
//      Windows MinGW:    g++ -O2 -std=c++17 cracker.cpp -o cracker.exe
//      Windows MSVC:     cl /O2 /EHsc /std:c++17 cracker.cpp
//
//  USO
//  ---
//      ./cracker users.txt 6     <- 6 hilos, archivo users.txt
// =============================================================================


// ---------- Cabeceras estandar de C++ ----------
#include <cstdint>     // tipos enteros de tamano fijo: uint8_t, uint32_t, uint64_t
#include <cstdio>      // fprintf de respaldo (no se usa, pero historicamente venia con el ejemplo)
#include <cstdlib>     // std::atoi para convertir argv[2] a entero
#include <cstring>     // std::memcpy, std::strcmp (manipulacion de buffers crudos para MD5)
#include <fstream>     // std::ifstream para leer users.txt linea a linea
#include <iostream>    // std::cout / std::cerr para salida y errores
#include <string>      // std::string para los campos usuario, hash, password
#include <vector>      // std::vector para el arreglo dinamico de usuarios y de hilos


// =============================================================================
//  CAPA DE PORTABILIDAD: HILOS Y MUTEX NATIVOS
// =============================================================================
//  Idea: el codigo de la logica usa nombres NEUTROS (thread_t, mutex_t,
//  MUTEX_LOCK, etc.). Aqui los mapeamos a la API real de cada SO. Si
//  manana hubiera que portarlo a otro SO, solo se anade otra rama #elif
//  sin tocar la logica del cracker.
// =============================================================================
#ifdef _WIN32
    // ------- Rama WINDOWS -------
    #include <windows.h>                 // CreateThread, CRITICAL_SECTION, etc.
    using thread_t = HANDLE;              // En Windows, un hilo se identifica por un HANDLE
    using mutex_t  = CRITICAL_SECTION;    // CRITICAL_SECTION es el mutex nativo intra-proceso
                                          // (mas rapido que un Mutex con kernel object).
    #define MUTEX_INIT(m)    InitializeCriticalSection(&(m))
    #define MUTEX_LOCK(m)    EnterCriticalSection(&(m))
    #define MUTEX_UNLOCK(m)  LeaveCriticalSection(&(m))
    #define MUTEX_DESTROY(m) DeleteCriticalSection(&(m))
    // En Windows la firma exigida por CreateThread es:
    //     DWORD WINAPI funcion(LPVOID parametro)
    // Por eso definimos THREAD_FUNC y THREAD_RET para emitir esa firma
    // cuando estamos en esta rama.
    #define THREAD_FUNC      DWORD WINAPI
    #define THREAD_RET       0
#else
    // ------- Rama POSIX (Linux, macOS, BSD, WSL) -------
    #include <pthread.h>                  // pthread_create, pthread_mutex_t, etc.
    using thread_t = pthread_t;           // En POSIX el hilo se identifica con pthread_t
    using mutex_t  = pthread_mutex_t;     // y el mutex con pthread_mutex_t
    #define MUTEX_INIT(m)    pthread_mutex_init(&(m), nullptr)
    #define MUTEX_LOCK(m)    pthread_mutex_lock(&(m))
    #define MUTEX_UNLOCK(m)  pthread_mutex_unlock(&(m))
    #define MUTEX_DESTROY(m) pthread_mutex_destroy(&(m))
    // En POSIX la firma exigida por pthread_create es:
    //     void *funcion(void *parametro)
    #define THREAD_FUNC      void *
    #define THREAD_RET       nullptr
#endif


// =============================================================================
//  CONSTANTES DEL PROBLEMA (vienen DIRECTO del enunciado)
// =============================================================================
constexpr int  MAX_USERS     = 50;   // "La cantidad maxima de usuarios a procesar es 50"
constexpr int  MAX_THREADS   = 6;    // "la cantidad maxima de hilos a ejecutar simultaneamente son 6"
constexpr int  MAX_PASS_LEN  = 4;    // "Las contrasenas poseen un tamano maximo de 4 caracteres"
constexpr int  ALPHABET_SIZE = 52;   // 26 minusculas + 26 mayusculas = [a-zA-Z]
constexpr int  MD5_HEX_LEN   = 33;   // un hash MD5 son 32 caracteres hex + el '\0' final

// Alfabeto sobre el que se hace fuerza bruta. El orden no importa para la
// correccion, solo determina en que orden se prueban las combinaciones.
static const char ALPHABET[ALPHABET_SIZE + 1] =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";


// =============================================================================
//  IMPLEMENTACION DE MD5 (RFC 1321)
// =============================================================================
//  MD5 toma un mensaje de cualquier longitud y produce un "digest" de 128 bits
//  (16 bytes / 32 hex). El algoritmo procesa el mensaje en BLOQUES de 64 bytes,
//  manteniendo un estado de 4 palabras de 32 bits (A,B,C,D) que se actualizan
//  con 64 operaciones por bloque divididas en 4 rondas (F, G, H, I).
//
//  Para nuestro cracker el flujo siempre es el mismo:
//      1) init(ctx)                   -> resetea el estado
//      2) update(ctx, candidato, len) -> mete el candidato (1 a 4 bytes)
//      3) finalize(ctx, bytes16)      -> produce los 16 bytes finales
//  Luego convertimos esos 16 bytes a una cadena hex de 32 caracteres y la
//  comparamos con el hash objetivo.
//
//  La implementacion esta encerrada en un namespace para no contaminar el
//  espacio global con nombres genericos como "init" o "transform".
// =============================================================================
namespace md5 {

// Estado interno de una computacion MD5 en curso.
struct Context {
    uint32_t state[4];   // las cuatro palabras A,B,C,D del estado interno
    uint64_t count;      // total de BITS procesados hasta el momento (para el padding final)
    uint8_t  buffer[64]; // buffer donde se acumulan bytes hasta completar un bloque de 64
};

// Helpers basicos del algoritmo MD5 (estan definidas en el RFC 1321).
//   rotl: rotacion circular a la izquierda de n bits.
//   F,G,H,I: las cuatro funciones logicas no-lineales de cada ronda.
inline uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
inline uint32_t F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
inline uint32_t G(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
inline uint32_t H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
inline uint32_t I(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }

// Macros para no repetir la misma estructura aritmetica en las 64 lineas
// de "transform". Cada FF/GG/HH/II corresponde a UNA operacion de UNA ronda
// del algoritmo. Las constantes magicas (0xd76aa478, etc.) son las que
// define el RFC; no son arbitrarias, vienen de seno(i) escalado.
#define FF(a,b,c,d,x,s,ac) { (a) += F((b),(c),(d)) + (x) + uint32_t(ac); (a) = rotl((a),(s)); (a) += (b); }
#define GG(a,b,c,d,x,s,ac) { (a) += G((b),(c),(d)) + (x) + uint32_t(ac); (a) = rotl((a),(s)); (a) += (b); }
#define HH(a,b,c,d,x,s,ac) { (a) += H((b),(c),(d)) + (x) + uint32_t(ac); (a) = rotl((a),(s)); (a) += (b); }
#define II(a,b,c,d,x,s,ac) { (a) += I((b),(c),(d)) + (x) + uint32_t(ac); (a) = rotl((a),(s)); (a) += (b); }

// transform(): aplica UN bloque de 64 bytes al estado interno.
// Se llama tantas veces como bloques tenga el mensaje (en nuestro caso,
// candidato + padding suman a lo sumo 64 bytes => UN solo bloque).
static void transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t x[16];
    // 1) Reinterpretar el bloque de 64 bytes como 16 palabras de 32 bits
    //    en little-endian (asi lo exige el RFC).
    for (int i = 0; i < 16; ++i) {
        x[i] =  uint32_t(block[i*4])
             | (uint32_t(block[i*4+1]) << 8)
             | (uint32_t(block[i*4+2]) << 16)
             | (uint32_t(block[i*4+3]) << 24);
    }
    // 2) Las 4 rondas de 16 operaciones cada una. Cada linea actualiza
    //    una de las palabras a/b/c/d en cierto orden cilico.
    FF(a,b,c,d,x[ 0], 7,0xd76aa478); FF(d,a,b,c,x[ 1],12,0xe8c7b756);
    FF(c,d,a,b,x[ 2],17,0x242070db); FF(b,c,d,a,x[ 3],22,0xc1bdceee);
    FF(a,b,c,d,x[ 4], 7,0xf57c0faf); FF(d,a,b,c,x[ 5],12,0x4787c62a);
    FF(c,d,a,b,x[ 6],17,0xa8304613); FF(b,c,d,a,x[ 7],22,0xfd469501);
    FF(a,b,c,d,x[ 8], 7,0x698098d8); FF(d,a,b,c,x[ 9],12,0x8b44f7af);
    FF(c,d,a,b,x[10],17,0xffff5bb1); FF(b,c,d,a,x[11],22,0x895cd7be);
    FF(a,b,c,d,x[12], 7,0x6b901122); FF(d,a,b,c,x[13],12,0xfd987193);
    FF(c,d,a,b,x[14],17,0xa679438e); FF(b,c,d,a,x[15],22,0x49b40821);
    GG(a,b,c,d,x[ 1], 5,0xf61e2562); GG(d,a,b,c,x[ 6], 9,0xc040b340);
    GG(c,d,a,b,x[11],14,0x265e5a51); GG(b,c,d,a,x[ 0],20,0xe9b6c7aa);
    GG(a,b,c,d,x[ 5], 5,0xd62f105d); GG(d,a,b,c,x[10], 9,0x02441453);
    GG(c,d,a,b,x[15],14,0xd8a1e681); GG(b,c,d,a,x[ 4],20,0xe7d3fbc8);
    GG(a,b,c,d,x[ 9], 5,0x21e1cde6); GG(d,a,b,c,x[14], 9,0xc33707d6);
    GG(c,d,a,b,x[ 3],14,0xf4d50d87); GG(b,c,d,a,x[ 8],20,0x455a14ed);
    GG(a,b,c,d,x[13], 5,0xa9e3e905); GG(d,a,b,c,x[ 2], 9,0xfcefa3f8);
    GG(c,d,a,b,x[ 7],14,0x676f02d9); GG(b,c,d,a,x[12],20,0x8d2a4c8a);
    HH(a,b,c,d,x[ 5], 4,0xfffa3942); HH(d,a,b,c,x[ 8],11,0x8771f681);
    HH(c,d,a,b,x[11],16,0x6d9d6122); HH(b,c,d,a,x[14],23,0xfde5380c);
    HH(a,b,c,d,x[ 1], 4,0xa4beea44); HH(d,a,b,c,x[ 4],11,0x4bdecfa9);
    HH(c,d,a,b,x[ 7],16,0xf6bb4b60); HH(b,c,d,a,x[10],23,0xbebfbc70);
    HH(a,b,c,d,x[13], 4,0x289b7ec6); HH(d,a,b,c,x[ 0],11,0xeaa127fa);
    HH(c,d,a,b,x[ 3],16,0xd4ef3085); HH(b,c,d,a,x[ 6],23,0x04881d05);
    HH(a,b,c,d,x[ 9], 4,0xd9d4d039); HH(d,a,b,c,x[12],11,0xe6db99e5);
    HH(c,d,a,b,x[15],16,0x1fa27cf8); HH(b,c,d,a,x[ 2],23,0xc4ac5665);
    II(a,b,c,d,x[ 0], 6,0xf4292244); II(d,a,b,c,x[ 7],10,0x432aff97);
    II(c,d,a,b,x[14],15,0xab9423a7); II(b,c,d,a,x[ 5],21,0xfc93a039);
    II(a,b,c,d,x[12], 6,0x655b59c3); II(d,a,b,c,x[ 3],10,0x8f0ccc92);
    II(c,d,a,b,x[10],15,0xffeff47d); II(b,c,d,a,x[ 1],21,0x85845dd1);
    II(a,b,c,d,x[ 8], 6,0x6fa87e4f); II(d,a,b,c,x[15],10,0xfe2ce6e0);
    II(c,d,a,b,x[ 6],15,0xa3014314); II(b,c,d,a,x[13],21,0x4e0811a1);
    II(a,b,c,d,x[ 4], 6,0xf7537e82); II(d,a,b,c,x[11],10,0xbd3af235);
    II(c,d,a,b,x[ 2],15,0x2ad7d2bb); II(b,c,d,a,x[ 9],21,0xeb86d391);
    // 3) Sumar el estado de salida al estado de entrada (Davies-Meyer).
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

// init(): pone el estado en los valores iniciales fijos del estandar MD5.
static void init(Context &ctx) {
    ctx.count = 0;
    ctx.state[0] = 0x67452301;
    ctx.state[1] = 0xefcdab89;
    ctx.state[2] = 0x98badcfe;
    ctx.state[3] = 0x10325476;
}

// update(): alimenta "len" bytes mas de mensaje. Si con esos bytes se
// completa uno o varios bloques de 64, los procesa con transform();
// los bytes sobrantes se quedan en ctx.buffer para la proxima llamada.
static void update(Context &ctx, const uint8_t *data, size_t len) {
    size_t index   = size_t((ctx.count >> 3) & 0x3F); // posicion dentro del buffer (0..63)
    size_t partlen = 64 - index;                       // cuanto falta para completar bloque
    size_t i = 0;
    ctx.count += uint64_t(len) << 3;                   // acumula bits totales

    if (len >= partlen) {
        // Hay suficiente para cerrar el buffer actual y procesarlo.
        std::memcpy(&ctx.buffer[index], data, partlen);
        transform(ctx.state, ctx.buffer);
        // Procesar todos los bloques completos que queden en "data".
        for (i = partlen; i + 63 < len; i += 64)
            transform(ctx.state, &data[i]);
        index = 0;
    }
    // Guardar el "rabo" que no completa un bloque para la siguiente llamada.
    std::memcpy(&ctx.buffer[index], &data[i], len - i);
}

// finalize(): aplica el padding final (un bit 1 + ceros + longitud en bits)
// y vuelca el estado a 16 bytes "digest".
static void finalize(Context &ctx, uint8_t digest[16]) {
    static const uint8_t padding[64] = { 0x80, 0 }; // bit 1 + 63 ceros
    uint8_t bits[8];
    uint64_t cnt = ctx.count;
    // 1) Empaquetar la longitud (en bits) como little-endian de 8 bytes.
    for (int i = 0; i < 8; ++i) bits[i] = uint8_t(cnt >> (i * 8));
    // 2) Calcular cuanto padding hace falta para que (mensaje + padding)
    //    quede a 56 mod 64 (asi al sumar los 8 bytes de longitud cae justo
    //    al final de un bloque de 64).
    size_t index  = size_t((ctx.count >> 3) & 0x3F);
    size_t padlen = (index < 56) ? (56 - index) : (120 - index);
    update(ctx, padding, padlen);
    update(ctx, bits, 8);
    // 3) Volcar el estado final (4 palabras de 32 bits) como 16 bytes LE.
    for (int i = 0; i < 4; ++i) {
        digest[i*4]   = uint8_t(ctx.state[i]);
        digest[i*4+1] = uint8_t(ctx.state[i] >> 8);
        digest[i*4+2] = uint8_t(ctx.state[i] >> 16);
        digest[i*4+3] = uint8_t(ctx.state[i] >> 24);
    }
}

// hex_of(): wrapper de conveniencia. Recibe una cadena cualquiera y
// produce su MD5 como string hexadecimal de 32 caracteres (terminado en \0).
// Esta es la unica funcion del namespace que el cracker llama directamente.
static void hex_of(const char *str, size_t len, char out[MD5_HEX_LEN]) {
    static const char hex[] = "0123456789abcdef";
    Context ctx;
    uint8_t d[16];
    init(ctx);
    update(ctx, reinterpret_cast<const uint8_t*>(str), len);
    finalize(ctx, d);
    // Cada byte se vuelca como dos digitos hex (nibble alto + nibble bajo).
    for (int i = 0; i < 16; ++i) {
        out[i*2]   = hex[d[i] >> 4];
        out[i*2+1] = hex[d[i] & 0xF];
    }
    out[32] = '\0';
}

// Limpiamos los #define para que estos nombres no se filtren fuera del namespace.
#undef FF
#undef GG
#undef HH
#undef II

} // namespace md5


// =============================================================================
//  ESTRUCTURAS COMPARTIDAS ENTRE HILOS
// =============================================================================
//  Estas variables son GLOBALES a proposito: deben ser accesibles por todos
//  los hilos por igual. En el ejemplo del enunciado se usa exactamente este
//  patron (variables globales + mutex).
// =============================================================================

// Un usuario: lo que se leyo del archivo + lo que el worker descubrira.
struct User {
    std::string user;      // nombre de usuario (lado izquierdo del "::")
    std::string hash;      // hash MD5 hex de 32 chars (lado derecho del "::")
    std::string password;  // contrasena en claro, que el worker rellenara al crackear
};

// El vector de usuarios y el indice de la siguiente tarea.
// La RAZON de que esten globales: cada hilo necesita verlos. Si fueran
// locales a main() tendriamos que pasarlos por argumento a cada worker,
// lo cual complica la firma exigida por pthread_create / CreateThread.
static std::vector<User> g_users;
static int     g_next_idx = 0;

// Dos mutex distintos, cada uno con un proposito muy claro:
//   - g_mutex_cola   protege la lectura/escritura de g_next_idx
//                    (la "cola" de trabajo). Sin este mutex dos hilos
//                    podrian leer el mismo indice y crackear el mismo
//                    usuario dos veces (o saltarse otro).
//   - g_mutex_salida protege std::cout. Sin este, dos hilos podrian
//                    intercalar caracteres en la misma linea y dejar
//                    una salida corrupta. Esto es exactamente lo que
//                    el enunciado llama "mala sobre-escritura del
//                    archivo de salida".
static mutex_t g_mutex_cola;
static mutex_t g_mutex_salida;


// =============================================================================
//  LOGICA DEL CRACKER (fuerza bruta)
// =============================================================================
//  Estrategia: para cada hash desconocido se prueban todas las cadenas de
//  longitud 1, luego todas las de longitud 2, ... hasta 4. Para una
//  longitud L hay 52^L combinaciones; se enumeran viendo el entero n en
//  base 52, donde cada "digito" indexa el ALPHABET.
//
//  Notar que estas funciones son PURAS (no tocan estado global ni mutex),
//  asi que varios hilos pueden ejecutarlas en paralelo sin sincronizacion.
// =============================================================================

// Prueba todas las combinaciones de longitud "len".
// Devuelve true y rellena "salida" si encuentra una; false si no.
static bool probar_longitud(const std::string &hash_obj, int len, std::string &salida) {
    char candidato[MAX_PASS_LEN + 1];  // buffer donde construimos el intento
    char hash[MD5_HEX_LEN];             // donde guardamos su MD5 para comparar
    long long total = 1;
    // total = 52^len, cantidad de combinaciones a probar.
    for (int i = 0; i < len; ++i) total *= ALPHABET_SIZE;
    candidato[len] = '\0';

    // n recorre 0..52^len - 1. Para cada n, lo descomponemos en base 52
    // para obtener los "digitos" que indexan el alfabeto.
    for (long long n = 0; n < total; ++n) {
        long long v = n;
        for (int i = 0; i < len; ++i) {
            candidato[i] = ALPHABET[v % ALPHABET_SIZE];
            v /= ALPHABET_SIZE;
        }
        // Calcular MD5(candidato) y comparar con el hash objetivo.
        md5::hex_of(candidato, size_t(len), hash);
        if (std::strcmp(hash, hash_obj.c_str()) == 0) {
            salida.assign(candidato, size_t(len));
            return true;
        }
    }
    return false;
}

// crackear(): prueba longitudes 1, 2, 3 y 4 en ese orden.
// Si ninguna funciona, marca la contrasena como "(no_encontrada)".
static void crackear(const std::string &hash_obj, std::string &salida) {
    for (int len = 1; len <= MAX_PASS_LEN; ++len) {
        if (probar_longitud(hash_obj, len, salida)) return;
    }
    salida = "(no_encontrada)";
}


// =============================================================================
//  WORKER: lo que ejecuta cada hilo
// =============================================================================
//  Patron: cada worker pide tareas (1 por iteracion) hasta que la cola se
//  agota. Es un pool de N consumidores compartiendo un indice. Asi:
//      * Si una contrasena resulta facil (longitud 1), su worker
//        rapidamente vuelve a pedir otra: balanceo automatico.
//      * Si una contrasena resulta dificil (longitud 4 sin suerte), el
//        worker se queda en ella pero los demas siguen consumiendo.
//  Esto es mejor que dividir "usuarios / N" a priori, porque las
//  longitudes desconocidas crean cargas muy desiguales.
// =============================================================================
static THREAD_FUNC worker(void *) {
    while (true) {
        int idx;

        // ------- Seccion critica 1: tomar el siguiente indice de la cola -------
        // Solo un hilo a la vez puede leer-y-incrementar g_next_idx.
        // Si no hubiera mutex, dos hilos podrian leer el mismo valor de
        // g_next_idx y trabajar sobre el mismo usuario.
        MUTEX_LOCK(g_mutex_cola);
        if (g_next_idx >= static_cast<int>(g_users.size())) {
            // No queda trabajo: salir del bucle (y por tanto del hilo).
            MUTEX_UNLOCK(g_mutex_cola);
            break;
        }
        idx = g_next_idx++;
        MUTEX_UNLOCK(g_mutex_cola);
        // ----------------------------------------------------------------------

        // FUERA del mutex: hacer el trabajo PESADO (millones de MD5).
        // Mantener el mutex aqui adentro convertiria el programa en
        // secuencial. Esta es la razon por la que existen dos mutex
        // pequenos en vez de uno grande.
        crackear(g_users[idx].hash, g_users[idx].password);

        // ------- Seccion critica 2: imprimir el resultado --------------------
        // Sin este mutex, dos hilos podrian intercalar caracteres en cout
        // y producir lineas corruptas como "miguelmaria\taaa\tVAkA\n".
        // El enunciado pide explicitamente proteger esta zona.
        MUTEX_LOCK(g_mutex_salida);
        std::cout << g_users[idx].user << '\t' << g_users[idx].password << '\n';
        std::cout.flush();   // forzar volcado por si la salida esta redirigida
        MUTEX_UNLOCK(g_mutex_salida);
        // ----------------------------------------------------------------------
    }
    return THREAD_RET;
}


// =============================================================================
//  LECTURA DEL ARCHIVO DE ENTRADA
// =============================================================================
//  Formato esperado: una linea por usuario, "usuario::hash_md5".
//  Se descartan lineas vacias, sin "::" o con un hash que no mida 32 chars.
//  Se respeta el limite MAX_USERS (50) cortando la lectura mas alla.
// =============================================================================
static bool cargar_usuarios(const std::string &ruta) {
    std::ifstream in(ruta);
    if (!in) {
        std::cerr << "No se pudo abrir el archivo: " << ruta << '\n';
        return false;
    }
    std::string linea;
    while (g_users.size() < MAX_USERS && std::getline(in, linea)) {
        // Si el archivo viene con saltos de linea de Windows (\r\n),
        // std::getline ya consume el \n pero deja el \r al final.
        if (!linea.empty() && linea.back() == '\r') linea.pop_back();
        if (linea.empty()) continue;

        // Buscar el separador "::". Si no esta, ignorar la linea.
        auto pos = linea.find("::");
        if (pos == std::string::npos) continue;

        User u;
        u.user = linea.substr(0, pos);     // todo antes de "::"
        u.hash = linea.substr(pos + 2);    // todo despues de "::"
        // Validacion minima: usuario no vacio y hash de 32 chars hex.
        if (u.user.empty() || u.hash.size() != 32) continue;
        g_users.push_back(std::move(u));
    }
    return !g_users.empty();
}


// =============================================================================
//  MAIN: orquestacion
// =============================================================================
//  Flujo:
//      1) Validar argumentos de linea de comandos.
//      2) Cargar usuarios del archivo.
//      3) Inicializar mutex.
//      4) Crear N hilos (1..6) que ejecutan worker().
//      5) Esperar (join) a que terminen todos.
//      6) Destruir mutex y salir.
// =============================================================================
int main(int argc, char *argv[]) {
    // ---------- 1) Validar argumentos ----------
    // El enunciado prohibe pedirle el numero de hilos al usuario por consola
    // de forma interactiva: tiene que venir como argumento.
    if (argc != 3) {
        std::cerr << "Modo de uso: " << argv[0] << " <archivo_entrada> <num_hilos>\n";
        return 1;
    }
    int n_hilos = std::atoi(argv[2]);
    if (n_hilos < 1 || n_hilos > MAX_THREADS) {
        std::cerr << "La cantidad de hilos debe estar entre 1 y " << MAX_THREADS << ".\n";
        return 1;
    }

    // ---------- 2) Cargar usuarios ----------
    if (!cargar_usuarios(argv[1])) {
        std::cerr << "No se cargaron usuarios desde el archivo.\n";
        return 1;
    }
    // No tiene sentido crear mas hilos que tareas: serian hilos ociosos.
    if (n_hilos > static_cast<int>(g_users.size())) {
        n_hilos = static_cast<int>(g_users.size());
    }

    // ---------- 3) Inicializar los mutex ANTES de crear los hilos ----------
    // Si un hilo intentara hacer LOCK sobre un mutex sin inicializar, seria
    // un comportamiento indefinido (en POSIX) o un error explicito (en Win).
    MUTEX_INIT(g_mutex_cola);
    MUTEX_INIT(g_mutex_salida);

    // Contenedor para los identificadores/HANDLEs de los hilos.
    // Es del tamano exacto n_hilos (no MAX_THREADS) para no desperdiciar.
    std::vector<thread_t> hilos(n_hilos);

    // ---------- 4 y 5) Crear y esperar hilos: dos implementaciones ----------
#ifdef _WIN32
    // ----- WINDOWS -----
    for (int i = 0; i < n_hilos; ++i) {
        // CreateThread:
        //   1) atributos de seguridad (nullptr = por defecto)
        //   2) tamano de pila (0 = el del proceso)
        //   3) puntero a la funcion del hilo (debe ser DWORD WINAPI ...)
        //   4) parametro que se pasa al hilo (no necesitamos, nullptr)
        //   5) flags de creacion (0 = arranca enseguida)
        //   6) puntero donde recibir el thread-id (no nos importa)
        hilos[i] = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
        if (hilos[i] == nullptr) {
            std::cerr << "CreateThread fallo en hilo " << i << '\n';
            return 1;
        }
    }
    // WaitForMultipleObjects con bWaitAll=TRUE bloquea hasta que TODOS los
    // handles esten senalizados, es decir, hasta que cada hilo termine.
    WaitForMultipleObjects(static_cast<DWORD>(n_hilos), hilos.data(), TRUE, INFINITE);
    // Cada HANDLE devuelto por CreateThread se debe cerrar para liberar
    // el kernel object asociado.
    for (int i = 0; i < n_hilos; ++i) CloseHandle(hilos[i]);
#else
    // ----- POSIX -----
    // pthread_attr_t lleva los atributos que normalmente vendrian
    // "por defecto" (tamano de pila, scheduling, joinable...).
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    for (int i = 0; i < n_hilos; ++i) {
        // pthread_create:
        //   1) puntero al pthread_t a rellenar
        //   2) atributos
        //   3) funcion del hilo (debe ser void*(*)(void*))
        //   4) parametro que se pasa al hilo
        if (pthread_create(&hilos[i], &attr, worker, nullptr) != 0) {
            std::cerr << "pthread_create fallo en hilo " << i << '\n';
            return 1;
        }
    }
    // pthread_join bloquea hasta que el hilo i termine. Asi el main no
    // retorna mientras haya hilos vivos.
    for (int i = 0; i < n_hilos; ++i) pthread_join(hilos[i], nullptr);
    pthread_attr_destroy(&attr);
#endif

    // ---------- 6) Limpieza ----------
    // Es buena practica destruir los mutex antes de salir, aunque el SO
    // tambien los liberaria al terminar el proceso.
    MUTEX_DESTROY(g_mutex_cola);
    MUTEX_DESTROY(g_mutex_salida);
    return 0;
}
