// SPDX-License-Identifier: MIT
// Cascading half-band FIR decimator + NCO frequency shifter for w1700k-stream (--decimate, --offset-hz).
// Reuses the linear-phase half-band filter taps from services/common/src/ddc_taps.h.
#pragma once

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "ddc_taps.h"

namespace w1700k_stream {

struct HalfBandStage {
    static constexpr unsigned kRing = 32;
    static constexpr unsigned kMask = kRing - 1;

    const float *side = nullptr;
    unsigned n_side = 0;
    unsigned pos = 0;
    float ev_i[kRing]{};
    float ev_q[kRing]{};
    float od_i[kRing]{};
    float od_q[kRing]{};
    bool have_even = false;
    float hold_i = 0.0f;
    float hold_q = 0.0f;

    void init(const float *taps, unsigned count)
    {
        side = taps;
        n_side = count;
        reset();
    }

    void reset()
    {
        pos = 0;
        have_even = false;
        hold_i = hold_q = 0.0f;
        std::memset(ev_i, 0, sizeof(ev_i));
        std::memset(ev_q, 0, sizeof(ev_q));
        std::memset(od_i, 0, sizeof(od_i));
        std::memset(od_q, 0, sizeof(od_q));
    }

    inline bool push(float in_i, float in_q, float &out_i, float &out_q)
    {
        if (!have_even) {
            hold_i = in_i;
            hold_q = in_q;
            have_even = true;
            return false;
        }
        have_even = false;
        pos = (pos + 1u) & kMask;
        ev_i[pos] = hold_i;
        ev_q[pos] = hold_q;
        od_i[pos] = in_i;
        od_q[pos] = in_q;

        const unsigned cidx = (pos - (n_side - 1u)) & kMask;
        float acc_i = 0.5f * ev_i[cidx];
        float acc_q = 0.5f * ev_q[cidx];
        for (unsigned j = 0; j < n_side; ++j) {
            const float h = side[j];
            const unsigned p_hi = (pos - (n_side - 1u - j)) & kMask;
            const unsigned p_lo = (pos - (n_side + j)) & kMask;
            acc_i += h * (od_i[p_hi] + od_i[p_lo]);
            acc_q += h * (od_q[p_hi] + od_q[p_lo]);
        }
        out_i = acc_i;
        out_q = acc_q;
        return true;
    }
};

class StreamDecimator {
public:
    static constexpr unsigned kMaxStages = 5;  // up to 32x decimation

    static bool valid_factor(unsigned d)
    {
        return d == 1 || d == 2 || d == 4 || d == 8 || d == 16 || d == 32;
    }

    void configure(unsigned decim, double offset_hz, double fs_in)
    {
        decim_ = valid_factor(decim) ? decim : 1u;
        offset_hz_ = offset_hz;
        fs_in_ = fs_in > 0.0 ? fs_in : 160e6;
        n_stages_ = 0;
        for (unsigned d = decim_; d > 1u && n_stages_ < kMaxStages; d >>= 1u) ++n_stages_;
        for (unsigned k = 0; k < n_stages_; ++k) {
            if (k + 1u == n_stages_)
                stages_[k].init(ddc_hb_sharp, DDC_HB_SHARP_SIDE);
            else if (k + 2u == n_stages_)
                stages_[k].init(ddc_hb_wide, DDC_HB_WIDE_SIDE);
            else
                stages_[k].init(ddc_hb_first, DDC_HB_FIRST_SIDE);
        }
        update_nco();
    }

    void reset()
    {
        for (unsigned k = 0; k < n_stages_; ++k) stages_[k].reset();
        phase_ = 0.0;
        osc_i_ = 1.0f;
        osc_q_ = 0.0f;
        renorm_ctr_ = 0;
    }

    void set_fs_in(double fs_in)
    {
        if (fs_in > 0.0 && fs_in != fs_in_) {
            fs_in_ = fs_in;
            update_nco();
        }
    }

    unsigned factor() const { return decim_; }
    double offset_hz() const { return offset_hz_; }
    bool active() const { return decim_ > 1u || offset_hz_ != 0.0; }

    // Process `n_in` interleaved complex int16 samples; writes decimated int16 I,Q pairs to `out`.
    // Returns number of output complex samples produced.
    size_t process(const int16_t *in_iq, size_t n_in, int16_t *out_iq, size_t out_cap_samples,
                   uint64_t *clipped_out = nullptr)
    {
        size_t produced = 0;
        uint64_t clipped = 0;
        const bool shift = (offset_hz_ != 0.0);

        for (size_t i = 0; i < n_in; ++i) {
            float x_i = float(in_iq[2 * i]);
            float x_q = float(in_iq[2 * i + 1]);

            if (shift) {
                const float r_i = x_i * osc_i_ - x_q * osc_q_;
                const float r_q = x_i * osc_q_ + x_q * osc_i_;
                x_i = r_i;
                x_q = r_q;
                const float next_i = osc_i_ * step_i_ - osc_q_ * step_q_;
                const float next_q = osc_i_ * step_q_ + osc_q_ * step_i_;
                osc_i_ = next_i;
                osc_q_ = next_q;
                phase_ += omega_;
                if (++renorm_ctr_ >= 256u) {
                    renorm_ctr_ = 0;
                    const double two_pi = 6.28318530717958647692;
                    phase_ = std::remainder(phase_, two_pi);
                    osc_i_ = float(std::cos(phase_));
                    osc_q_ = float(std::sin(phase_));
                }
            }

            bool ready = true;
            for (unsigned k = 0; k < n_stages_; ++k) {
                if (!stages_[k].push(x_i, x_q, x_i, x_q)) {
                    ready = false;
                    break;
                }
            }
            if (ready && produced < out_cap_samples) {
                out_iq[2 * produced] = clamp_i16(x_i, clipped);
                out_iq[2 * produced + 1] = clamp_i16(x_q, clipped);
                ++produced;
            }
        }
        if (clipped_out) *clipped_out += clipped;
        return produced;
    }

private:
    static inline int16_t clamp_i16(float v, uint64_t &clipped)
    {
        long x = std::lround(v);
        if (x > 32767) {
            ++clipped;
            return 32767;
        }
        if (x < -32768) {
            ++clipped;
            return -32768;
        }
        return int16_t(x);
    }

    void update_nco()
    {
        const double two_pi = 6.28318530717958647692;
        omega_ = -two_pi * (offset_hz_ / fs_in_);
        step_i_ = float(std::cos(omega_));
        step_q_ = float(std::sin(omega_));
        phase_ = 0.0;
        osc_i_ = 1.0f;
        osc_q_ = 0.0f;
        renorm_ctr_ = 0;
    }

    unsigned decim_ = 1;
    unsigned n_stages_ = 0;
    double offset_hz_ = 0.0;
    double fs_in_ = 160e6;
    double omega_ = 0.0;
    double phase_ = 0.0;
    float osc_i_ = 1.0f, osc_q_ = 0.0f;
    float step_i_ = 1.0f, step_q_ = 0.0f;
    unsigned renorm_ctr_ = 0;
    HalfBandStage stages_[kMaxStages];
};

}  // namespace w1700k_stream
