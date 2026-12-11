// Threaded explicit five-point finite-difference solver for the 2D
// Fisher-KPP equation
//
//     u_t = D (u_xx + u_yy) + r u (1 - u)
//
// on a node-centered nx*ny grid with uniform spacings hx, hy and
// zero-flux (Neumann) boundary enforcement. Time integration is forward
// Euler with a CFL safety factor against the explicit diffusion limit
//
//     dt <= 1 / (2 D (1/hx^2 + 1/hy^2)).
//
// The core is templated on the scalar type so the same discretization can
// be run in double (production) and long double (independent rounding
// shadow record). This is a numerical solver for the PDE run; its error
// diagnostics live in separate records and are NEVER folded into the
// certificate's discrete-interpolation claim.
#pragma once

#include "util.hpp"
#include <cmath>
#include <cstdint>
#include <vector>
#include <stdexcept>
#include <algorithm>

namespace fkpp {

struct FkppParams {
    int nx = 1024;
    int ny = 1024;
    double hx = 1.0;
    double hy = 1.0;
    double D = 0.2;
    double r = 0.05;
    double cflSafety = 0.5; // fraction of the stability limit
    int steps = 1280;

    double stabilityDt() const {
        double denom = 2.0 * D * (1.0 / (hx * hx) + 1.0 / (hy * hy));
        if (denom <= 0.0) throw std::runtime_error("bad diffusion spacing/coefficient");
        return 1.0 / denom;
    }
    double dt() const { return cflSafety * stabilityDt(); }
    double finalTime() const { return (double)steps * dt(); }
};

// Smooth radial "holding pool" initial condition: amplitude inside radius R
// with a smoothstep transition of width `width`, plus a constant background
// (default 0, so the field starts as a localized pool).
struct PoolInit {
    double cx = 512.0;
    double cy = 512.0;
    double radius = 140.0;
    double width = 24.0;
    double amplitude = 0.95;
    double background = 0.0;

    template <class T>
    T valueAt(T x, T y) const {
        T dx = x - T(cx);
        T dy = y - T(cy);
        T d = std::sqrt(dx * dx + dy * dy);
        T w = T(width);
        T q = (T(radius) + w * T(0.5) - d) / w;
        if (q < T(0)) q = T(0);
        if (q > T(1)) q = T(1);
        T s = q * q * (T(3) - T(2) * q); // smoothstep
        return T(background) + T(amplitude - background) * s;
    }
};

template <class T>
struct FkppField {
    FkppParams p;
    std::vector<T> u;
    std::vector<T> unew;

    explicit FkppField(const FkppParams& params) : p(params) {
        size_t n = (size_t)p.nx * (size_t)p.ny;
        u.assign(n, T(0));
        unew.assign(n, T(0));
    }

    size_t idx(int i, int j) const { return (size_t)(j * p.nx + i); }

    void initializePool(const PoolInit& init) {
        for (int j = 0; j < p.ny; ++j) {
            T y = T(j) * T(p.hy);
            for (int i = 0; i < p.nx; ++i) {
                T x = T(i) * T(p.hx);
                u[idx(i, j)] = init.valueAt<T>(x, y);
            }
        }
    }

    // Advance one explicit step. Row strips are distributed across `pool`;
    // the caller owns the pool and calls waitIdle-equivalent via submit/
    // barrier. Here we submit one job per strip and block on a local barrier
    // implemented with a small atomic counter + condition through the pool's
    // waitIdle (all queued jobs for this step are the only pending work).
    void step(T dt, unsigned jobs, ThreadPool& pool) {
        const int nx = p.nx, ny = p.ny;
        const T D = T(p.D), r = T(p.r);
        const T invHx2 = T(1) / (T(p.hx) * T(p.hx));
        const T invHy2 = T(1) / (T(p.hy) * T(p.hy));
        // Each directional second derivative uses center coefficient -2;
        // together they form the 5-point Laplacian with center coefficient -4.
        const T two = T(2);
        const T one = T(1);

        unsigned strips = std::max(1u, std::min<unsigned>(jobs, (unsigned)ny));
        int rowsPer = (ny + (int)strips - 1) / (int)strips;

        for (unsigned s = 0; s < strips; ++s) {
            int j0 = (int)s * rowsPer;
            int j1 = std::min(ny, j0 + rowsPer);
            if (j0 >= ny) break;
            pool.submit([&, j0, j1] {
                for (int j = j0; j < j1; ++j) {
                    bool edgeJ = (j == 0 || j == ny - 1);
                    size_t row = (size_t)j * nx;
                    for (int i = 0; i < nx; ++i) {
                        if (i == 0 || i == nx - 1 || edgeJ) {
                            // Boundary nodes: zero-flux Neumann is applied
                            // after the interior update; seed with old value.
                            unew[row + i] = u[row + i];
                            continue;
                        }
                        T uc = u[row + i];
                        T ux = (u[row + i - 1] + u[row + i + 1] - two * uc) * invHx2;
                        T uy = (u[row - nx + i] + u[row + nx + i] - two * uc) * invHy2;
                        T reaction = r * uc * (one - uc);
                        unew[row + i] = uc + dt * (D * (ux + uy) + reaction);
                    }
                }
            });
        }
        pool.waitIdle();

        // Enforce Neumann zero-flux on the new field by copying the adjacent
        // interior value onto each boundary node.
        for (int i = 0; i < nx; ++i) {
            unew[idx(i, 0)] = unew[idx(i, 1)];
            unew[idx(i, ny - 1)] = unew[idx(i, ny - 2)];
        }
        for (int j = 0; j < ny; ++j) {
            unew[idx(0, j)] = unew[idx(1, j)];
            unew[idx(nx - 1, j)] = unew[idx(nx - 2, j)];
        }
        u.swap(unew);
    }

    // Run `p.steps` rounds, returning wall nanoseconds. Progress goes to
    // stderr every `progressEvery` steps when verbose is true.
    uint64_t run(unsigned jobs, ThreadPool& pool, bool verbose = false,
                 int progressEvery = 256) {
        T dt = T(p.dt());
        double dtD = p.dt();
        uint64_t t0 = nowNanos();
        for (int s = 0; s < p.steps; ++s) {
            step(dt, jobs, pool);
            if (verbose && (progressEvery <= 0 || (s + 1) % progressEvery == 0 ||
                            s + 1 == p.steps)) {
                std::fprintf(stderr, "  step %d/%d t=%.3f VmRSS=%.1f MiB\n",
                             s + 1, p.steps, (double)(s + 1) * dtD,
                             currentRssBytes() / 1048576.0);
            }
        }
        return nowNanos() - t0;
    }

    // Extract a horizontal probe row (fixed j) as decimal tokens via a
    // caller-supplied encoder. Coordinate token for sample i is its x coord.
    template <class Enc>
    std::vector<std::string> rowValueTokens(int j, Enc enc) const {
        std::vector<std::string> out;
        out.reserve(p.nx);
        for (int i = 0; i < p.nx; ++i) out.push_back(enc(u[idx(i, j)]));
        return out;
    }
    template <class Enc>
    std::vector<std::string> colValueTokens(int i, Enc enc) const {
        std::vector<std::string> out;
        out.reserve(p.ny);
        for (int j = 0; j < p.ny; ++j) out.push_back(enc(u[idx(i, j)]));
        return out;
    }
};

} // namespace fkpp
