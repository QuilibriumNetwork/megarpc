// Copyright (C) 2025-26 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

// megarpc: upstream generates these with bindgen from the execution repo's
// category/statesync/statesync_version.h (v0.16.7); they are written out here so the crate
// builds without the C++ sources.

pub const MONAD_STATESYNC_MAJOR: u16 = 1;
pub const MONAD_STATESYNC_MINOR_2: u16 = 2;
pub const MONAD_STATESYNC_MINOR_3: u16 = 3;
pub const MONAD_STATESYNC_VERSION_MIN: u32 = (MONAD_STATESYNC_MAJOR as u32) << 16 | MONAD_STATESYNC_MINOR_2 as u32;
pub const MONAD_STATESYNC_VERSION: u32 = (MONAD_STATESYNC_MAJOR as u32) << 16 | MONAD_STATESYNC_MINOR_3 as u32;
