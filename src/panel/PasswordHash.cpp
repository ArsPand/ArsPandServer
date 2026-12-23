#include "PasswordHash.h"

#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include <cstdint>
#include <cstdlib>
#include <vector>

namespace {

constexpr unsigned Iterations = 200000;
constexpr size_t HashBytes = 32;

std::string toHex(const uint8_t* data, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (size_t i = 0; i < length; i++) {
        text += digits[data[i] >> 4];
        text += digits[data[i] & 15];
    }
    return text;
}

std::string derive(const std::string& password, const std::string& salt, unsigned iterations)
{
    uint8_t hash[HashBytes];
    if (!PKCS5_PBKDF2_HMAC(password.data(), password.size(), reinterpret_cast<const uint8_t*>(salt.data()), salt.size(), iterations,
                           EVP_sha256(), sizeof(hash), hash))
        return std::string();
    return toHex(hash, sizeof(hash));
}

} // namespace

namespace PasswordHash {

std::string randomHex(size_t bytes)
{
    std::vector<uint8_t> data(bytes);
    RAND_bytes(data.data(), data.size());
    return toHex(data.data(), data.size());
}

std::string create(const std::string& password)
{
    const std::string salt = randomHex(16);
    return "pbkdf2$" + std::to_string(Iterations) + "$" + salt + "$" + derive(password, salt, Iterations);
}

bool matches(const std::string& password, const std::string& stored)
{
    const size_t first = stored.find('$');
    const size_t second = first == std::string::npos ? first : stored.find('$', first + 1);
    const size_t third = second == std::string::npos ? second : stored.find('$', second + 1);
    if (third == std::string::npos || stored.compare(0, first, "pbkdf2") != 0)
        return false;
    const unsigned long iterations = std::strtoul(stored.c_str() + first + 1, nullptr, 10);
    if (iterations == 0 || iterations > 10000000)
        return false;
    const std::string hash = derive(password, stored.substr(second + 1, third - second - 1), static_cast<unsigned>(iterations));
    return hash.size() == stored.size() - third - 1 && CRYPTO_memcmp(hash.data(), stored.data() + third + 1, hash.size()) == 0;
}

} // namespace PasswordHash
