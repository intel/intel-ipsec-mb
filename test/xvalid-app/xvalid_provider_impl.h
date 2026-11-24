/**********************************************************************
  Copyright(c) 2026, Intel Corporation All rights reserved.

  SPDX-License-Identifier: BSD-3-Clause
**********************************************************************/

#ifndef XVAL_PROV_IMPL_H
#define XVAL_PROV_IMPL_H

#include "xvalid_provider.h"

struct xval_prov_impl {
        const char *name;
        int (*init)(struct xval_prov *provider, const struct xval_prov_params *params);
};

int
xval_prov_private_init(struct xval_prov *provider, const struct xval_prov_params *params);

extern const struct xval_prov_impl xval_prov_native_impl;
extern const struct xval_prov_impl xval_prov_sse_impl;
extern const struct xval_prov_impl xval_prov_avx2_impl;
extern const struct xval_prov_impl xval_prov_avx512_impl;
extern const struct xval_prov_impl xval_prov_avx10_impl;

#endif /* XVAL_PROV_IMPL_H */
