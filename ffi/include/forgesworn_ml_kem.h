#ifndef FORGESWORN_ML_KEM_H
#define FORGESWORN_ML_KEM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FORGESWORN_ML_KEM_OK 0
#define FORGESWORN_ML_KEM_ERR_INVALID_ARG -1
#define FORGESWORN_ML_KEM_ERR_INVALID_EK -2
#define FORGESWORN_ML_KEM_ERR_INVALID_DK -3

#define FORGESWORN_ML_KEM_512_EK_LEN 800
#define FORGESWORN_ML_KEM_512_DK_LEN 1632
#define FORGESWORN_ML_KEM_512_CT_LEN 768

#define FORGESWORN_ML_KEM_768_EK_LEN 1184
#define FORGESWORN_ML_KEM_768_DK_LEN 2400
#define FORGESWORN_ML_KEM_768_CT_LEN 1088

#define FORGESWORN_ML_KEM_1024_EK_LEN 1568
#define FORGESWORN_ML_KEM_1024_DK_LEN 3168
#define FORGESWORN_ML_KEM_1024_CT_LEN 1568

#define FORGESWORN_ML_KEM_SS_LEN 32
#define FORGESWORN_ML_KEM_SEED_LEN 32

int32_t forgesworn_ml_kem_512_check_ek(const uint8_t *ek, size_t ek_len);
int32_t forgesworn_ml_kem_512_keygen(const uint8_t *d32, const uint8_t *z32, uint8_t *ek_out, size_t ek_len, uint8_t *dk_out, size_t dk_len);
int32_t forgesworn_ml_kem_512_encaps(const uint8_t *ek, size_t ek_len, const uint8_t *m32, uint8_t *ct_out, size_t ct_len, uint8_t *ss_out32);
int32_t forgesworn_ml_kem_512_decaps(const uint8_t *dk, size_t dk_len, const uint8_t *ct, size_t ct_len, uint8_t *ss_out32);

int32_t forgesworn_ml_kem_768_check_ek(const uint8_t *ek, size_t ek_len);
int32_t forgesworn_ml_kem_768_keygen(const uint8_t *d32, const uint8_t *z32, uint8_t *ek_out, size_t ek_len, uint8_t *dk_out, size_t dk_len);
int32_t forgesworn_ml_kem_768_encaps(const uint8_t *ek, size_t ek_len, const uint8_t *m32, uint8_t *ct_out, size_t ct_len, uint8_t *ss_out32);
int32_t forgesworn_ml_kem_768_decaps(const uint8_t *dk, size_t dk_len, const uint8_t *ct, size_t ct_len, uint8_t *ss_out32);

int32_t forgesworn_ml_kem_1024_check_ek(const uint8_t *ek, size_t ek_len);
int32_t forgesworn_ml_kem_1024_keygen(const uint8_t *d32, const uint8_t *z32, uint8_t *ek_out, size_t ek_len, uint8_t *dk_out, size_t dk_len);
int32_t forgesworn_ml_kem_1024_encaps(const uint8_t *ek, size_t ek_len, const uint8_t *m32, uint8_t *ct_out, size_t ct_len, uint8_t *ss_out32);
int32_t forgesworn_ml_kem_1024_decaps(const uint8_t *dk, size_t dk_len, const uint8_t *ct, size_t ct_len, uint8_t *ss_out32);

#ifdef __cplusplus
}
#endif

#endif
