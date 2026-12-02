// SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
// SPDX-License-Identifier: BSD-2-Clause
#pragma once

namespace moq::fabric {

    /// Official major.minor.bug when built by `make release` or from tag v<VERSION>. Otherwise dev-<git commit>.
    const char* LibraryVersion();

} // namespace moq::fabric
