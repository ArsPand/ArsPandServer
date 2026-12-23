#ifndef PASSWORDHASH_H
#define PASSWORDHASH_H

#include <cstddef>
#include <string>

// The password of the panel is stored as "pbkdf2$<iterations>$<salt hex>$<hash hex>" (PBKDF2-HMAC-SHA256), never as text.
namespace PasswordHash {

std::string create(const std::string& password);
bool matches(const std::string& password, const std::string& stored);
// |bytes| random bytes as hex
std::string randomHex(size_t bytes);

} // namespace PasswordHash

#endif // PASSWORDHASH_H
