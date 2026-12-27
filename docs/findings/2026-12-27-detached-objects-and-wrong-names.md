# Detached objects, wrong names and ship projectiles

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Detaching an object

The original has two functions, not the one function with flags of the later source:

- 0x00B237B0 `Object::detachFromObject()`, virtual;
- 0x00B23670 `Object::detachFromObject(bool)`, where the argument says whether the object is left in world space.

The rebuilt version put a detached object in the world cell. The original keeps it in the cell it was in, so
an object dropped inside a building stays in that room. The earlier rebuilt version was live.

## Wrong names

A function with the wrong name is replaced by the wrong code. Five names were corrected in this round. Two of them
were live and have been taken off the live list:

- 0x00571CB0 is `Transform::rotate_p2l`, not `Object::rotate_w2o`. Its callers pass the result of
  `getTransform_o2w` in `ecx`.
- 0x00794F00 is not `RibbonTrailAppearance::LocalShaderPrimitive::isAlive`.

`Transform::rotate_p2l` has no copy in our build, because the compiler always inlines it. It stays with the original.

## Later-era features removed

- Ship projectiles: the hit ends the bolt in the same function. The separate hit and miss data is later.
- Particle emitters: extra floor collision rules.
- Skeletal appearance, look-at and target pitch, overhead map, popup menu, planet halo, workspace, game menu and
  command browser: later settings and members.
- Object type list: cut to the 214 names of the original.
- The incubator window and its messages, and the footprint reattach manager, are not in this client.

## Checks

- Compared with round 23: field order 130 failing (132 before), virtual slots 21, return sizes 26 (30), calls 728
  (738), call shape 780 (792). The six new call entries come from the renamed rotation function.
- The size of `PlayParticleSystemAction` now agrees with the original (0x230).
- Shared variables: 28,334 functions checked, 26,683 agree, 22 lack a variable.
- 837 more functions passed the in-game run and are live, 20,399 in total. The run reaches character creation; it
  does not exercise ships, mounts or buildings.

## Known difference

`CreatureObject::onRiderDismountedMount` 0x00435B30 gives the rider the full transform of the mount. The rebuilt
version sets a position only. It is corrected in the next round.
