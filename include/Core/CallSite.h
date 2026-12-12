#pragma once

// Comprobación de los "call sites" que se parchean en mitad de funciones del juego.
// En 1.7.x los offsets internos pueden haber cambiado: si un sitio no está verificado
// NO se parchea, y se escribe en el log la información necesaria para encontrarlo.
namespace Hooks::CallSite
{
inline std::uintptr_t CallTarget(std::uintptr_t site)
{
  return site + 5 + *reinterpret_cast<const std::int32_t*>(site + 1);
}

// Devuelve 0 si la dirección no es el inicio de una función de Address Library
inline std::uint64_t FindID(const REL::Offset2ID& db, std::uintptr_t address)
{
  const auto rva = address - REL::Module::get().base();
  const auto it  = std::lower_bound(db.begin(), db.end(), rva, [](const auto& e, std::uintptr_t v) {
    return e.offset < v;
  });
  return it != db.end() && it->offset == rva ? it->id : 0;
}

// Lista todas las llamadas de la función (hasta la siguiente función conocida)
inline void Dump(const char* name, std::uintptr_t func)
{
  const REL::Offset2ID db;
  const auto base = REL::Module::get().base();
  const auto text = REL::Module::get().segment(REL::Segment::textx);
  const auto next = std::upper_bound(db.begin(), db.end(), func - base,
                                     [](std::uintptr_t v, const auto& e) { return v < e.offset; });
  auto end = func + 0x1500;
  if (next != db.end())
    end = std::min<std::uintptr_t>(end, base + next->offset);

  for (auto p = func; p + 5 <= end; ++p) {
    if (*reinterpret_cast<const std::uint8_t*>(p) != 0xE8)
      continue;
    const auto target = CallTarget(p);
    if (target < text.address() || target >= text.address() + text.size())
      continue;
    if (const auto id = FindID(db, target))
      logger::info("  [{}] +0x{:X} -> ID {}", name, p - func, id);
  }
}

// aeOffset: offset verificado en 1.6.x
// offset17: offset en 1.7.x (0 = todavía sin verificar)
// targetID: ID (AE) de la función llamada; si se conoce, en 1.7.x se busca por destino
// Devuelve 0 si el hook no se puede instalar con seguridad.
inline std::uintptr_t Resolve(const char* name, std::uintptr_t func, std::ptrdiff_t oldOffset,
                              std::ptrdiff_t offset17, std::uint64_t targetID = 0)
{
  const bool is17 = !REL::Module::IsVR() && REL::Module::IsAtLeast(SKSE::RUNTIME_SSE_1_7_99);
  std::uintptr_t site = 0;

  if (!is17) {
    site = func + oldOffset;
  } else if (targetID) {
    const auto want = REL::ID(targetID).address();
    int found       = 0;
    for (std::size_t i = 0; i < 0x1000; ++i) {
      const auto p = func + i;
      if (*reinterpret_cast<const std::uint8_t*>(p) == 0xE8 && CallTarget(p) == want) {
        site = p;
        ++found;
      }
    }
    if (found != 1)
      site = 0;
  } else if (offset17) {
    site = func + offset17;
  }

  if (!site || *reinterpret_cast<const std::uint8_t*>(site) != 0xE8) {
    logger::error("Hook {} NO instalado. Llamadas encontradas en la función:", name);
    Dump(name, func);
    return 0;
  }

  const REL::Offset2ID db;
  logger::info("Hook {}: +0x{:X} -> ID {}", name, site - func, FindID(db, CallTarget(site)));
  return site;
}
}  // namespace Hooks::CallSite
