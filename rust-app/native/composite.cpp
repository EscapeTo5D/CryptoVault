// CryptoVault adapter for the original KeePassXC 2.7.9 CompositeKey.
// Only data owned by the calling Rust thread crosses this C boundary.
#include "keys/CompositeKey.h"
#include "keys/ChallengeResponseKey.h"
#include "keys/PasswordKey.h"
#include "keys/FileKey.h"
#include "crypto/kdf/Kdf.h"
#include "format/KeePass2.h"
#include <botan/mem_ops.h>
#include <cstdint>
#include <cstring>
#include <limits>

namespace {
// Supply the already acquired ENC4 response. Never query another device or
// apply a different challenge padding scheme to an existing vault.
class VaultResponse final : public ChallengeResponseKey
{
public:
    VaultResponse(const QByteArray& seed, const QByteArray& response)
        : seed_(seed), response_(response) {}

    bool challenge(const QByteArray& seed) override
    {
        return seed == seed_ && response_.size() == 20;
    }
    QByteArray rawKey() const override { return response_; }

private:
    const QByteArray seed_;
    const QByteArray response_;
};

// Use the public transform path so the original code handles all components,
// including challenge response. The following Argon2id stage stays in Rust.
class VaultKdfInput final : public Kdf
{
public:
    VaultKdfInput() : Kdf(KeePass2::KDF_ARGON2ID) {}
    bool transform(const QByteArray& raw, QByteArray& result) const override
    {
        if (raw.size() != 32) {
            return false;
        }
        result = raw;
        return true;
    }
    bool processParameters(const QVariantMap&) override { return false; }
    QVariantMap writeParameters() override { return {}; }
    QSharedPointer<Kdf> clone() const override { return {}; }
    QString toString() const override { return {}; }
    int benchmark(int) const override { return -1; }
};
}

extern "C" int cv_kpxc_composite(const std::uint16_t* password, std::size_t units,
                                 const char* secret, std::size_t secret_len,
                                 const char* salt, unsigned char* out) noexcept
{
    if (!password || !secret || !salt || !out || (secret_len != 32 && secret_len != 52)
        || units > static_cast<std::size_t>(std::numeric_limits<int>::max() / 3)) {
        return 0;
    }
    try {
        // Borrow UTF-16 code units without treating a leading U+FEFF as a BOM.
        static_assert(sizeof(QChar) == sizeof(std::uint16_t));
        const auto pw = QString::fromRawData(reinterpret_cast<const QChar*>(password), static_cast<int>(units));
        const auto seed = QByteArray::fromRawData(salt, 32);
        auto pass = QSharedPointer<PasswordKey>::create(pw);
        auto check = pass->rawKey();
        if (check.size() != 32) {
            return 0;
        }
        Botan::secure_scrub_memory(check.data(), check.size());
        auto file = QSharedPointer<FileKey>::create();
        file->setRawKey(QByteArray::fromRawData(secret, 32));
        CompositeKey key;
        key.addKey(pass);
        key.addKey(file);
        if (secret_len == 52) {
            key.addChallengeResponseKey(
                QSharedPointer<VaultResponse>::create(seed, QByteArray::fromRawData(secret + 32, 20)));
        }
        VaultKdfInput input;
        if (!input.setSeed(seed)) {
            return 0;
        }
        QByteArray result;
        const bool ok = key.transform(input, result) && result.size() == 32;
        if (ok) {
            std::memcpy(out, result.constData(), 32);
        }
        if (!result.isEmpty()) {
            Botan::secure_scrub_memory(result.data(), result.size());
        }
        return ok ? 1 : 0;
    } catch (...) {
        // No C++ exception may unwind through Rust or count as a bad password.
        return 0;
    }
}
