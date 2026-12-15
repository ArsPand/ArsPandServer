#include "Authentication.h"

namespace Authentication {

ParseResult parseRequest(std::string_view received, size_t& consumed, std::string& username, std::string& password)
{
    if (received.empty())
        return ParseResult::Incomplete;
    if (static_cast<uint8_t>(received[0]) != Version)
        return ParseResult::Invalid;
    if (received.size() < 2)
        return ParseResult::Incomplete;

    const size_t userLength = static_cast<uint8_t>(received[1]);
    if (userLength == 0)
        return ParseResult::Invalid;
    if (received.size() < 2 + userLength + 1)
        return ParseResult::Incomplete;

    const size_t passwordLength = static_cast<uint8_t>(received[2 + userLength]);
    const size_t total = 2 + userLength + 1 + passwordLength;
    if (received.size() < total)
        return ParseResult::Incomplete;

    username.assign(received.substr(2, userLength));
    password.assign(received.substr(3 + userLength, passwordLength));
    consumed = total;
    return ParseResult::Complete;
}

std::string makeResponse(uint8_t status)
{
    std::string response(2, '\0');
    response[0] = static_cast<char>(Version);
    response[1] = static_cast<char>(status);
    return response;
}

} // namespace Authentication
