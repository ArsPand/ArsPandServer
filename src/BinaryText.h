#ifndef BINARYTEXT_H
#define BINARYTEXT_H

#include <string>


// Bytes (a VPN handshake header may hold binary) in the three spellings the panel and the app use.
namespace BinaryText {

std::string ToBase64(const std::string &bytes);
// Strict: standard alphabet with padding, no whitespace. False when the text is not valid base64.
bool FromBase64(const std::string &text, std::string &bytes);

std::string ToHex(const std::string &bytes);                 // "47 45 54" (lower case, one space between bytes)
// Accepts "4745 54", "47:45:54", "0x47 0x45" ... any spaces, ':' or '-' between the digits. False on anything else.
bool FromHex(const std::string &text, std::string &bytes);

// A readable spelling: printable ASCII and valid UTF-8 stay as they are, \r \n \t \\ and every other byte becomes an escape
// (\r \n \t \\ \xHH). Escape(Unescape(x)) can differ from x, Unescape(Escape(bytes)) == bytes always.
std::string Escape(const std::string &bytes);
// \r \n \t \0 \\ \xHH are escapes. A lone backslash before anything else is an error. A real line break in the text is kept as it is.
bool Unescape(const std::string &text, std::string &bytes, std::string &error);

} // namespace BinaryText

#endif // BINARYTEXT_H
