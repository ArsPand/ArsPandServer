#include "CertificateMaker.h"

#include <openssl/bio.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <unistd.h>

namespace {

bool writeBio(const std::string& path, BIO* bio, mode_t mode, std::string& error)
{
    const uint8_t* data = nullptr;
    size_t length = 0;
    BIO_mem_contents(bio, &data, &length);
    unlink(path.c_str());
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    bool ok = fd >= 0 && write(fd, data, length) == static_cast<ssize_t>(length);
    if (fd >= 0)
        ok = close(fd) == 0 && ok;
    if (!ok)
        error = path + ": " + std::strerror(errno);
    return ok;
}

} // namespace

bool makeSelfSignedCertificate(const std::string& name, const std::string& certFile, const std::string& keyFile, std::string& error)
{
    error = "cannot make the certificate";
    if (name.empty() || name.size() > 64 || name.find_first_of(",:/\n\r ") != std::string::npos) {
        unsigned char ipv6[16];
        if (inet_pton(AF_INET6, name.c_str(), ipv6) != 1) {
            error = "the name must be a domain name or an IP address";
            return false;
        }
    }

    bssl::UniquePtr<EC_KEY> ec(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    bssl::UniquePtr<EVP_PKEY> key(EVP_PKEY_new());
    bssl::UniquePtr<X509> cert(X509_new());
    if (!ec || !key || !cert || !EC_KEY_generate_key(ec.get()) || !EVP_PKEY_set1_EC_KEY(key.get(), ec.get()))
        return false;

    uint64_t serial = 0;
    RAND_bytes(reinterpret_cast<uint8_t*>(&serial), sizeof(serial));
    X509_set_version(cert.get(), X509_VERSION_3);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), serial >> 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3650L * 24 * 3600);
    X509_set_pubkey(cert.get(), key.get());
    X509_NAME* subject = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8, reinterpret_cast<const uint8_t*>(name.data()), static_cast<int>(name.size()), -1, 0);
    X509_set_issuer_name(cert.get(), subject);

    unsigned char address[16];
    const bool isAddress = inet_pton(AF_INET, name.c_str(), address) == 1 || inet_pton(AF_INET6, name.c_str(), address) == 1;
    const std::string alternative = (isAddress ? "IP:" : "DNS:") + name;
    bssl::UniquePtr<X509_EXTENSION> extension(X509V3_EXT_nconf_nid(nullptr, nullptr, NID_subject_alt_name, alternative.c_str()));
    if (!extension || !X509_add_ext(cert.get(), extension.get(), -1) || !X509_sign(cert.get(), key.get(), EVP_sha256()))
        return false;

    bssl::UniquePtr<BIO> certText(BIO_new(BIO_s_mem()));
    bssl::UniquePtr<BIO> keyText(BIO_new(BIO_s_mem()));
    if (!PEM_write_bio_X509(certText.get(), cert.get())
        || !PEM_write_bio_PrivateKey(keyText.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr))
        return false;
    return writeBio(certFile, certText.get(), 0644, error) && writeBio(keyFile, keyText.get(), 0600, error);
}
