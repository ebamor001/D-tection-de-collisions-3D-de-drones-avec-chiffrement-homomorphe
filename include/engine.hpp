#ifndef ENGINE_HPP
#define ENGINE_HPP

#include "openfhe.h"
#include "binfhecontext.h"
#include "types.hpp"
#include <vector>
#include <memory>
#include <string>
#include <iostream>

using namespace lbcrypto;

class CryptoEngine {
public:
    using CryptoContextCKKS = CryptoContext<DCRTPoly>;
    using CiphertextCKKS    = Ciphertext<DCRTPoly>;
    using PlaintextCKKS     = Plaintext;
    using KeyPairCKKS       = KeyPair<DCRTPoly>;

    struct Config {
        uint32_t      multDepth;
        uint32_t      scaleModSize;
        uint32_t      batchSize;
        SecurityLevel secLevel;
        uint32_t      ringDim;
        
        BINFHE_PARAMSET slBin;
        uint32_t      logQ_ccLWE;
        double        scaleSign;
        double        guardGain;
        uint32_t      switchValues;

        Config()
            : multDepth(18),
              scaleModSize(50),
              batchSize(64),
              secLevel(HEStd_NotSet),
              ringDim(8192),
              slBin(TOY),
              logQ_ccLWE(21),
              scaleSign(64.0),
              guardGain(1e4),
              switchValues(16) {}
    };

    CryptoEngine();
    ~CryptoEngine() = default;

    // Init / state
    void   initialize(const Config& cfg = Config());
    bool   isInitialized()    const { return initialized; }
    
    void   setupSchemeSwitching();
    bool   isSwitchingReady() const { return switchingReady; }

    // I/O
    CiphertextCKKS encryptValue(double value);
    CiphertextCKKS encryptVector(const std::vector<double>& v);
    std::vector<double> decryptVector(const CiphertextCKKS& ct, uint32_t n = 0);
    double             decryptValue(const CiphertextCKKS& ct);

    // Arithmetic
    CiphertextCKKS add   (const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS sub   (const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS mult  (const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS negate(const CiphertextCKKS& a);
    
    // Rotation and reduction
    CiphertextCKKS rotate(const CiphertextCKKS& x, int32_t index);
    CiphertextCKKS sum4(const CiphertextCKKS& x);
    CiphertextCKKS sumAll(const CiphertextCKKS& x);
    CiphertextCKKS reduce4ToSlot0(const CiphertextCKKS& x);  // NOUVEAU

    // Comparisons (scalar)
    CiphertextCKKS compareGreaterThanZero(const CiphertextCKKS& x);
    CiphertextCKKS compareValues(const CiphertextCKKS& a, const CiphertextCKKS& b);

    // Comparisons (batched)
    CiphertextCKKS compareGtZeroPacked(const CiphertextCKKS& xPacked, uint32_t kSlots);
    
    std::pair<CiphertextCKKS, CiphertextCKKS>
    compareWithGuardPacked(const CiphertextCKKS& xPacked, double tau, uint32_t kSlots);
    
    CiphertextCKKS isZeroWithGuardPackedScaled(
        const CiphertextCKKS& xPacked, double tau, double gain, uint32_t kSlots);
    
    // Guard band comparisons (scalar)
    std::pair<CiphertextCKKS, CiphertextCKKS>
    compareWithGuard(const CiphertextCKKS& x, double tau);
    
    CiphertextCKKS compareGEWithGuard(const CiphertextCKKS& a,
                                      const CiphertextCKKS& b, double tau);
    
    CiphertextCKKS isZeroWithGuard(const CiphertextCKKS& x, double tau);
    CiphertextCKKS isZeroWithGuardScaled(const CiphertextCKKS& x, double tau, double gain);

    // Debug helpers
    void debugDump(const char* tag, const CiphertextCKKS& x, int k = 4);  // NOUVEAU

    // Info / debug
    void   printParameters() const;
    size_t getSlotCount()    const { return config.batchSize; }
    void   printNoise(const CiphertextCKKS&, const std::string& label = "") const;
    
    
    void loadContext(
        const CryptoContextCKKS& loadedCC,
        const KeyPairCKKS& loadedKeys,
        const Config& cfg
    );
    
    CryptoContextCKKS getCKKSContext() const { return cc; }
    const KeyPairCKKS& getKeys()       const { return keys; }
    const Config& getConfig()          const { return config; }

    uint32_t getCompareSlots() const { return config.switchValues; }


    // Constantes alignées
    CiphertextCKKS constLike(const CiphertextCKKS& ref, double c);
    CiphertextCKKS oneLike(const CiphertextCKKS& ref);

    // Opérateurs logiques booléens (sur bits approx {0,1})
    CiphertextCKKS eNot(const CiphertextCKKS& a);
    CiphertextCKKS eAnd(const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS eOr(const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS eXor(const CiphertextCKKS& a, const CiphertextCKKS& b);

    // Comparaison <= 0
    CiphertextCKKS compareLEZero(const CiphertextCKKS& x);

    // Near-zero avec carré
    CiphertextCKKS isNearZeroSquared(const CiphertextCKKS& x, double tau);

    // Compare x <= threshold
    CiphertextCKKS compareLE(const CiphertextCKKS& x, double thr);

    // Comparaisons supplémentaires
    CiphertextCKKS compareGEZero(const CiphertextCKKS& x);
    CiphertextCKKS isNearZeroBand(const CiphertextCKKS& x, double tau);
    CiphertextCKKS betweenWithTol(const CiphertextCKKS& x, const CiphertextCKKS& a, 
                                const CiphertextCKKS& b, double eps);
    
    // On-segment par projection et colinéarité
    CiphertextCKKS onSegmentHE_full(const IntPoint& p, const IntPoint& q, 
                                    const IntPoint& r, double tauOri, double epsProj);
    
    // Comparaisons strictes et non-strictes
    CiphertextCKKS compareGT(const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS compareGE(const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS compareLE(const CiphertextCKKS& a, const CiphertextCKKS& b);

    // Comparaisons dérivées de compareGreaterThanZero
    CiphertextCKKS ltZero(const CiphertextCKKS& x);
    CiphertextCKKS geZero(const CiphertextCKKS& x);
    CiphertextCKKS gt(const CiphertextCKKS& a, const CiphertextCKKS& b);
    CiphertextCKKS ge(const CiphertextCKKS& a, const CiphertextCKKS& b);

    void testComparePolarity();
    //ALICE BOB PART
    void initializeAB(const Config& cfg) {
    config = cfg;

    CCParams<CryptoContextCKKSRNS> params;

    // avant batching
    // params.SetMultiplicativeDepth(17);
    // apres batching
    // 17 -> 20 : marge pour le cross product 3D (+3 multiplications)
    params.SetMultiplicativeDepth(30);

    params.SetScalingModSize(50);
    params.SetFirstModSize(60);
    params.SetScalingTechnique(FLEXIBLEAUTO);
    params.SetSecurityLevel(HEStd_NotSet);
    params.SetRingDim(8192);

    // avant batching
    // params.SetBatchSize(1);                  // 1 seule valeur par ciphertext
    // apres batching
    // config.batchSize = 4096 (ringDim/2 = nombre max de slots)
    // Le cout de chaque operation est IDENTIQUE que batchSize soit 1 ou 4096.
    params.SetBatchSize(config.batchSize);

    params.SetSecretKeyDist(UNIFORM_TERNARY);
    params.SetKeySwitchTechnique(HYBRID);
    params.SetNumLargeDigits(3);

    // avant batching
    // config.multDepth = 17;
    // config.scaleModSize = 50;
    // config.batchSize = 1;
    // config.ringDim = 8192;
    // apres batching
    config.multDepth    = 30;
    config.scaleModSize = 50;
    config.ringDim      = 8192;

    cc = GenCryptoContext(params);

    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(SCHEMESWITCH);

    keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    // avant batching
    // (rien - aucune cle de rotation en mode scalaire)
    // apres batching
    // Cles de rotation {1,-1,2,-2,...,2048,-2048} pour rotate(), sum4(), sumAll()
    if (config.batchSize > 1) {
        std::vector<int32_t> rotIndices;
        // Powers of 2 for sumAll / sum4
        for (int32_t i = 1; i < (int32_t)config.batchSize; i *= 2) {
            rotIndices.push_back(i);
            rotIndices.push_back(-i);
        }
        // Small indices ±1..±5 required by extractSlotTo0 (protocol: slots 0-5)
        for (int32_t i = 1; i <= 5; ++i) {
            auto contains = [&](int32_t v) {
                for (auto x : rotIndices) if (x == v) return true;
                return false;
            };
            if (!contains(i))  rotIndices.push_back(i);
            if (!contains(-i)) rotIndices.push_back(-i);
        }
        cc->EvalRotateKeyGen(keys.secretKey, rotIndices);
        std::cout << "[CE] Rotation keys generated for "
                  << rotIndices.size() << " indices\n";
    }

    initialized = true;

    // avant batching
    // std::cout << "CryptoEngine initialized with switching-ready context (scalar mode)\n";
    // apres batching
    std::cout << "CryptoEngine initialized (batch mode, "
              << config.batchSize << " slots)\n";
    printParameters();
}

    void setupSchemeSwitchingAB() {
        checkInitialized();

        try {
            SchSwchParams swp;
            swp.SetSecurityLevelCKKS(HEStd_NotSet);
            swp.SetSecurityLevelFHEW(config.slBin);

            if (config.logQ_ccLWE < 23) {
                std::cout << "[CE] Adjusting logQ_ccLWE to 23 (minimum)\n";
                config.logQ_ccLWE = 23;
            }
            swp.SetCtxtModSizeFHEWLargePrec(config.logQ_ccLWE);

            // avant batching
            // swp.SetNumSlotsCKKS(1);   // 1 seul slot par scheme switch
            // swp.SetNumValues(1);
            // apres batching
            // N slots convertis en UN seul appel = gain x150
            uint32_t numSlots = config.switchValues;
            swp.SetNumSlotsCKKS(numSlots);
            swp.SetNumValues(numSlots);

            lweSK = cc->EvalSchemeSwitchingSetup(swp);
            cc->EvalSchemeSwitchingKeyGen(keys, lweSK);
            cc->EvalCKKStoFHEWPrecompute(static_cast<double>(config.scaleSign));

            auto ccLWE = cc->GetBinCCForSchemeSwitch();
            const uint32_t L = config.logQ_ccLWE;
            auto modulusLWE = 1u << L;
            auto beta = ccLWE->GetBeta().ConvertToInt();
            auto pLWE = modulusLWE / (2u * beta);
            pLWE_ = pLWE;

            cc->EvalCompareSwitchPrecompute(pLWE, config.scaleSign);

            switchingReady = true;
            // avant batching
            // std::cout << "Scheme switching setup complete (scalar mode)\n";
            // apres batching
            std::cout << "Scheme switching setup complete (batch mode, "
                    << numSlots << " slots)\n";
            std::cout << "[CE] pLWE=" << pLWE
                    << ", scaleSign=" << config.scaleSign
                    << ", guardGain=" << config.guardGain
                    << ", switchSlots=" << numSlots << "\n";
        }
        catch (const std::exception& e) {
            std::cerr << "Error setting up scheme switching: " << e.what() << std::endl;
            throw;
        }
    }

    // ===== Alice-Bob / serialized context loading =====

    void loadPublicContextAB(
        CryptoContextCKKS externalCC,
        uint32_t batchSize,
        uint32_t switchValues,
        const std::string& btkData,
        const PublicKey<DCRTPoly>& pk = nullptr
    );

    void loadRemoteContextAB(
        CryptoContextCKKS externalCC,
        const PublicKey<DCRTPoly>& pk,
        uint32_t batchSize = 64,
        uint32_t switchValues = 64
    );

    void loadContextAB(
        CryptoContextCKKS externalCC,
        const PublicKey<DCRTPoly>& pk,
        const PrivateKey<DCRTPoly>& sk,
        uint32_t batchSize = 64,
        uint32_t switchValues = 64
    );
    
private:
    CryptoContextCKKS cc;
    KeyPairCKKS       keys;
    Config            config;
    bool              initialized     = false;
    bool              switchingReady  = false;
    LWEPrivateKey     lweSK;
    uint32_t          pLWE_ = 0;

    void checkInitialized()    const;
    void checkSwitchingReady() const;
    
    static uint32_t towersOf(const CiphertextCKKS& ct);
    static void     dbgCt(const char* tag, const CiphertextCKKS& ct);
    void            dbgContextTowers() const;

    CiphertextCKKS rawCompareZero(const CiphertextCKKS& x);

};

#endif // ENGINE_HPP
