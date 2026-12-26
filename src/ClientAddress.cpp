#include "ClientAddress.h"

#include <arpa/inet.h>

namespace {

char lowerCase(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

// the value of the header |name| (lower case, with its colon) at the start of a line, in its canonical form; "" when not an IP
std::string addressOf(std::string_view bytes, std::string_view name)
{
    for (size_t i = 1; i + name.size() <= bytes.size(); i++) {     // (never the request line: from 1, after a '\n')
        if (bytes[i - 1] != '\n')
            continue;
        size_t k = 0;
        while (k < name.size() && lowerCase(bytes[i + k]) == name[k])
            k++;
        if (k != name.size())
            continue;

        size_t begin = i + name.size();
        while (begin < bytes.size() && (bytes[begin] == ' ' || bytes[begin] == '\t'))
            begin++;
        size_t end = begin;
        while (end < bytes.size() && bytes[end] != '\r' && bytes[end] != '\n' && end - begin < INET6_ADDRSTRLEN)
            end++;
        while (end > begin && (bytes[end - 1] == ' ' || bytes[end - 1] == '\t'))
            end--;

        const std::string value(bytes.substr(begin, end - begin));
        unsigned char binary[16];
        char text[INET6_ADDRSTRLEN];
        for (const int family : { AF_INET, AF_INET6 }) {
            if (value.find('\0') == std::string::npos && inet_pton(family, value.c_str(), binary) == 1
                && inet_ntop(family, binary, text, sizeof(text)))
                return text;
        }
        return std::string();
    }
    return std::string();
}

}

std::string ClientAddress::fromHandshake(std::string_view handshake)
{
    const std::string ipv6 = addressOf(handshake, "cf-connecting-ipv6:");
    return ipv6.empty() ? addressOf(handshake, "cf-connecting-ip:") : ipv6;
}
