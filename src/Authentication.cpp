#include "Authentication.h"

#include "LetterPacket.h"

namespace Authentication {

bool decodeRequest(const std::string& content, std::string& username, std::string& password)
{
    if (content.size() < 3)
        return false;
    const size_t userLength = static_cast<unsigned char>(content[0]);
    if (userLength == 0 || content.size() < 1 + userLength + 1)
        return false;
    const size_t passwordLength = static_cast<unsigned char>(content[1 + userLength]);
    if (content.size() != 1 + userLength + 1 + passwordLength)
        return false;

    username = content.substr(1, userLength);
    password = content.substr(2 + userLength, passwordLength);
    return true;
}

std::string makeResponse(uint8_t status)
{
    return LetterPacket::encodeRandom(std::string(1, static_cast<char>(status)), 0, 24);
}

} // namespace Authentication
