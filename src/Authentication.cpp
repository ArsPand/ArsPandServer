#include "Authentication.h"

#include "AuthPacket.h"

namespace Authentication {

bool decodeRequest(const std::string& content, std::string& username, std::string& password, std::string& deviceId)
{
    if (content.size() < 3)
        return false;
    const size_t userLength = static_cast<unsigned char>(content[0]);
    if (userLength == 0 || content.size() < 1 + userLength + 1)
        return false;
    const size_t passwordLength = static_cast<unsigned char>(content[1 + userLength]);
    const size_t fixed = 1 + userLength + 1 + passwordLength;
    if (content.size() != fixed && content.size() != fixed + DeviceIdLength)
        return false;

    username = content.substr(1, userLength);
    password = content.substr(2 + userLength, passwordLength);
    deviceId = content.size() == fixed ? std::string() : content.substr(fixed, DeviceIdLength);
    return true;
}

std::string deviceIdText(const std::string& deviceId)
{
    if (deviceId.size() != DeviceIdLength)
        return std::string();
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (unsigned char c : deviceId) {
        text += digits[c >> 4];
        text += digits[c & 0x0F];
    }
    return text;
}

std::string makeResponse(uint8_t status)
{
    return AuthPacket::encodeRandom(std::string(1, static_cast<char>(status)), 0, 24);
}

} // namespace Authentication
