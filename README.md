# 🔐 JWT Implementation Demo

## Implémentation complète de JSON Web Tokens (JWT) en Java

Ce projet démontre l'implémentation complète des JWT **sans bibliothèques tierces**, utilisant uniquement les API standard de Java pour la cryptographie.

---

## 📋 Table des matières

1. [Objectifs](#-objectifs)
2. [Structure d'un JWT](#-structure-dun-jwt)
3. [Algorithmes implémentés](#-algorithmes-implémentés)
4. [Architecture du code](#-architecture-du-code)
5. [Fonctionnalités](#-fonctionnalités)
6. [Exécution](#-exécution)
7. [Tests et validations](#-tests-et-validations)
8. [Exemples de sortie](#-exemples-de-sortie)

---

## 🎯 Objectifs

- ✅ Comprendre la structure d'un JWT : `header.payload.signature` (Base64URL)
- ✅ Implémenter une signature **HMAC-SHA256** (clé symétrique)
- ✅ Implémenter une signature **RSA-SHA256** (clé privée/publique)
- ✅ Vérifier une signature (recalcul/validation)
- ✅ Gérer l'expiration du token (`exp`)

---

## 🏗 Structure d'un JWT

Un JWT est composé de **3 parties** séparées par des points (`.`) :

```
xxxxx.yyyyy.zzzzz
  │      │      │
  │      │      └── Signature (Base64URL)
  │      └── Payload (Base64URL)
  └── Header (Base64URL)
```

### 1. Header (En-tête)

Contient le type de token et l'algorithme de signature :

```json
{
  "alg": "HS256",    // Algorithme: HS256 (HMAC) ou RS256 (RSA)
  "typ": "JWT"       // Type: JWT
}
```

### 2. Payload (Charge utile)

Contient les claims (revendications) du token :

```json
{
  "sub": "ahmed",           // Subject: identifiant de l'utilisateur
  "role": "admin",          // Rôle personnalisé
  "iat": 1767720451,        // Issued At: timestamp de création
  "exp": 1767720751         // Expiration: timestamp d'expiration (iat + 300s)
}
```

### 3. Signature

Créée en signant `base64Url(header) + "." + base64Url(payload)` avec :
- **HMAC-SHA256** : clé secrète symétrique
- **RSA-SHA256** : clé privée asymétrique

---

## 🔑 Algorithmes implémentés

### HMAC-SHA256 (HS256)

| Caractéristique | Description |
|-----------------|-------------|
| **Type** | Signature symétrique |
| **Clé** | Une seule clé secrète partagée |
| **Algorithme Java** | `HmacSHA256` |
| **Usage** | Signature ET vérification avec la même clé |

```java
Mac mac = Mac.getInstance("HmacSHA256");
SecretKeySpec keySpec = new SecretKeySpec(secretKey.getBytes(), "HmacSHA256");
mac.init(keySpec);
byte[] signature = mac.doFinal(data.getBytes());
```

### RSA-SHA256 (RS256)

| Caractéristique | Description |
|-----------------|-------------|
| **Type** | Signature asymétrique |
| **Clés** | Paire clé privée / clé publique (2048 bits) |
| **Algorithme Java** | `SHA256withRSA` |
| **Usage** | Signature avec clé privée, vérification avec clé publique |

```java
// Génération des clés
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
keyGen.initialize(2048);
KeyPair keyPair = keyGen.generateKeyPair();

// Signature
Signature signature = Signature.getInstance("SHA256withRSA");
signature.initSign(privateKey);
signature.update(data.getBytes());
byte[] sig = signature.sign();

// Vérification
signature.initVerify(publicKey);
signature.update(data.getBytes());
boolean valid = signature.verify(sig);
```

---

## 📁 Architecture du code

```
JWT/
├── JWTDemo.java      # Fichier principal avec toutes les fonctionnalités
└── README.md         # Documentation
```

### Classes et méthodes principales

```java
public class JWTDemo {
    
    // ═══════════════════════════════════════════════════════════
    // ENCODAGE BASE64URL
    // ═══════════════════════════════════════════════════════════
    
    static String base64UrlEncode(byte[] data)     // Encode en Base64URL
    static String base64UrlEncode(String data)     // Surcharge pour String
    static byte[] base64UrlDecodeToBytes(String)   // Décode en bytes
    static String base64UrlDecode(String encoded)  // Décode en String
    
    // ═══════════════════════════════════════════════════════════
    // CONSTRUCTION JWT
    // ═══════════════════════════════════════════════════════════
    
    static String buildSigningInput(header, payload)  // Crée header.payload
    static String buildJWT(signingInput, signature)   // Crée le token complet
    
    // ═══════════════════════════════════════════════════════════
    // HMAC-SHA256
    // ═══════════════════════════════════════════════════════════
    
    static byte[] signHmacSha256(data, secretKey)     // Signe avec HMAC
    static String createHmacJwt(header, payload, key) // Crée JWT HMAC
    static boolean verifyHmacSignature(token, key)    // Vérifie signature
    
    // ═══════════════════════════════════════════════════════════
    // RSA-SHA256
    // ═══════════════════════════════════════════════════════════
    
    static KeyPair generateRsaKeyPair()                  // Génère RSA 2048
    static byte[] signRsaSha256(data, privateKey)        // Signe avec RSA
    static String createRsaJwt(header, payload, privKey) // Crée JWT RSA
    static boolean verifyRsaSignature(token, pubKey)     // Vérifie signature
    
    // ═══════════════════════════════════════════════════════════
    // VALIDATION GÉNÉRIQUE
    // ═══════════════════════════════════════════════════════════
    
    static String extractAlgorithm(token)       // Extrait "alg" du header
    static Long extractExpiration(token)        // Extrait "exp" du payload
    static ValidationStatus validateToken(...)  // Validation complète
    
    // ═══════════════════════════════════════════════════════════
    // ENUM DE STATUT
    // ═══════════════════════════════════════════════════════════
    
    enum ValidationStatus {
        VALID,              // Token valide
        INVALID_SIGNATURE,  // Signature incorrecte
        EXPIRED,            // Token expiré
        MALFORMED           // Token malformé
    }
}
```

---

## ⚙️ Fonctionnalités

### 1. Encodage Base64URL

L'encodage Base64URL diffère du Base64 standard :

| Base64 Standard | Base64URL |
|-----------------|-----------|
| `+` | `-` |
| `/` | `_` |
| `=` (padding) | Supprimé |

```java
String encoded = base64UrlEncode("Hello World!");
// Résultat: "SGVsbG8gV29ybGQh" (pas de =, +, /)
```

### 2. Création de JWT

```java
// Header HMAC
String header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";

// Payload avec expiration
String payload = "{\"sub\":\"ahmed\",\"role\":\"admin\",\"iat\":1234567890,\"exp\":1234568190}";

// Création du token HMAC
String token = createHmacJwt(header, payload, "ma-cle-secrete");

// Création du token RSA
KeyPair keyPair = generateRsaKeyPair();
String rsaToken = createRsaJwt(header, payload, keyPair.getPrivate());
```

### 3. Validation de JWT

```java
ValidationStatus status = validateToken(token, hmacSecret, rsaPublicKey);

switch (status) {
    case VALID:             // ✅ Token valide
    case INVALID_SIGNATURE: // ❌ Signature incorrecte
    case EXPIRED:           // ⏰ Token expiré
    case MALFORMED:         // 🔴 Token malformé
}
```

---

## 🚀 Exécution

### Prérequis

- **Java JDK 8+** installé
- Variable d'environnement `JAVA_HOME` configurée

### Compilation et exécution

```bash
# Compilation
javac JWTDemo.java

# Exécution
java JWTDemo
```

### Commande unique (Windows PowerShell)

```powershell
javac JWTDemo.java; if ($?) { java JWTDemo }
```

### Commande unique (Linux/Mac)

```bash
javac JWTDemo.java && java JWTDemo
```

---

## 🧪 Tests et validations

Le programme exécute automatiquement **8 tests** pour valider toutes les fonctionnalités :

### Tests de succès ✅

| Test | Description | Résultat attendu |
|------|-------------|------------------|
| 1 | Token HMAC valide | `VALID` |
| 2 | Token RSA valide | `VALID` |

### Tests d'échec (détection d'attaques) ❌

| Test | Description | Résultat attendu |
|------|-------------|------------------|
| 3 | Payload modifié (1 caractère) | `INVALID_SIGNATURE` |
| 4 | Signature modifiée (1 caractère) | `INVALID_SIGNATURE` |
| 5 | Mauvaise clé secrète HMAC | `INVALID_SIGNATURE` |
| 6 | Signature RSA avec mauvaise clé privée | `INVALID_SIGNATURE` |
| 7 | Vérification RSA avec mauvaise clé publique | `INVALID_SIGNATURE` |
| 8 | Token expiré | `EXPIRED` |
| 9 | Token malformé (partie manquante) | `MALFORMED` |
| 10 | Token avec Base64 invalide | `MALFORMED` |

---

## 📊 Exemples de sortie

### Token HMAC-SHA256 généré

```
Header:    eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
Payload:   eyJzdWIiOiJhaG1lZCIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc2NzcyMDQ1MSwiZXhwIjoxNzY3NzIwNzUxfQ
Signature: PhDQ6JfoJA2Tax1XVdhYCV7tSglI8qNcXFQ0v8CT8-Q

Token complet:
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhaG1lZCIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc2NzcyMDQ1MSwiZXhwIjoxNzY3NzIwNzUxfQ.PhDQ6JfoJA2Tax1XVdhYCV7tSglI8qNcXFQ0v8CT8-Q
```

### Token RSA-SHA256 généré

```
Header:    eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
Payload:   eyJzdWIiOiJhaG1lZCIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc2NzcyMDQ1MSwiZXhwIjoxNzY3NzIwNzUxfQ
Signature: dv7UhXnNwdcDYffsz42dV6BzuAxpWV_2pHH6NjjZyqU... (342 caractères)
```

### Résultat des tests

```
✓ PASS - Base64URL encoding/decoding
✓ PASS - HMAC signature verification
✓ PASS - RSA signature verification
✓ PASS - Tampered payload detection
✓ PASS - Tampered signature detection
✓ PASS - Wrong HMAC key detection
✓ PASS - Wrong RSA private key detection
✓ PASS - Wrong RSA public key detection
✓ PASS - Expired token detection
✓ PASS - Malformed token detection
```

---

## 📚 Concepts clés

### Pourquoi Base64URL ?

Base64URL est utilisé car :
- Les caractères `+` et `/` ont une signification spéciale dans les URLs
- Le padding `=` peut causer des problèmes dans les query strings
- Base64URL remplace `+` → `-`, `/` → `_` et supprime `=`

### HMAC vs RSA

| Aspect | HMAC (HS256) | RSA (RS256) |
|--------|--------------|-------------|
| **Type de clé** | Symétrique | Asymétrique |
| **Sécurité** | Clé secrète partagée | Clé publique distribuable |
| **Performance** | Plus rapide | Plus lent |
| **Taille signature** | 32 bytes | 256 bytes |
| **Cas d'usage** | API internes | Authentification distribuée |

### Validation du token

La validation vérifie dans l'ordre :
1. **Structure** : Le token a 3 parties séparées par `.`
2. **Algorithme** : L'en-tête contient un `alg` valide
3. **Signature** : Recalcul et comparaison
4. **Expiration** : `exp` > temps actuel

---

## 🔒 Sécurité

### Bonnes pratiques

- ✅ Utiliser des clés HMAC d'au moins 256 bits
- ✅ Utiliser des clés RSA d'au moins 2048 bits
- ✅ Vérifier TOUJOURS l'expiration (`exp`)
- ✅ Utiliser HTTPS pour transmettre les tokens
- ✅ Ne jamais stocker de données sensibles dans le payload

### Attaques prévenues

- ❌ **Modification du payload** → Signature invalide
- ❌ **Modification de la signature** → Vérification échoue
- ❌ **Utilisation d'une mauvaise clé** → Signature invalide
- ❌ **Token expiré** → Rejeté automatiquement

---

## 📝 Licence

Ce projet est fourni à des fins éducatives pour comprendre le fonctionnement interne des JWT.

---

## 👤 Auteur

Projet de démonstration JWT - Implémentation sans bibliothèques tierces

---

*Dernière mise à jour : Janvier 2026*
