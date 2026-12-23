#ifndef CERTIFICATEMAKER_H
#define CERTIFICATEMAKER_H

#include <string>

// Makes a self-signed certificate (ECDSA P-256, 10 years) and its private key and writes them as PEM files, the key readable by
// the owner only. |name| goes into the subject and the subject alternative name (a DNS name or an IP address).
bool makeSelfSignedCertificate(const std::string& name, const std::string& certFile, const std::string& keyFile, std::string& error);

#endif // CERTIFICATEMAKER_H
