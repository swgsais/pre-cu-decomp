# Window library: no UI scale, no extra text pass

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.
Addresses are observed. Names come from the later source and are inferred unless a string or RTTI proves them.

## Later-era features found through absent names

A window property is looked up by name, so a property the original supports leaves its name in the file. These
names are absent from the original, and the code behind them is gone from the rebuilt client:

- `UIWidget`: AcceptsMoveFromChildren, AutoRegister, ForwardMoveToParent, LockDiagonal, PalShade, ResizeInset,
  Scale, ShrinkWrap;
- `UIPage`: ParentSize and the Wrap method;
- `UIButton`: RenderIconBehind; `UIVolumePage`: DoNotOverrideMaximumSize; `UIColorEffector`: ForceColor;
- `UITable`: DrawGridLines, LogicalRowIndex;
- `UIPie`: PieAngleClipFinish, PieUseTextureOnce, SquaredOff and the Leftover stretch type.

The scale factor was the largest. The later source passes every mouse and drawing coordinate through a scale
lookup. The original only adds and subtracts locations and scroll offsets.

## Differences in kept functions

- `UIRenderHelper::RenderWidget` 0x01168080 draws a widget once. The later source draws text in a second pass and
  keeps lists of text to draw last.
- `UIWidget::SetRect` 0x01105F50 sets the location first, then the size.
- `UIWidget::SetLocation` 0x01106160 and `SetSize` 0x011061E0 always reset the packing location.
- `UIWidget::SetTooltip` 0x01106460 and `SetLocalTooltip` 0x01106640 take one argument (`ret 4`).
- `UIWidget::SetVisible` 0x011068B0 does not mark the parent page for packing.
- `UIWidget::ProcessMessage` 0x01106E00 scrolls by the wheel value itself, not five times that value.
- `UIPage::Pack` 0x010FE200 packs the children only; `UIPage::ReleaseMouseLock` 0x010FD710 ignores the scroll offset.
- `UIManager::Render` 0x010E7230 has no list of widgets to draw last.
- `UIPie::RenderRing` 0x01135160 uses the opposite order of the second and third corner in all four triangles.
- `UIVolumePage::Render` 0x0113D1B0 skips cells outside the visible part. The later source lost this test.
- `UITable::SelectRow` 0x01140C50 only stores the row and tells its listeners.
- `CuiLayer::EngineCanvas::setZ` 0x009A17B0 always sets the depth and does not flush.
- `YawSkeletalAnimationTemplate::install` 0x0080E610 is the only animation type that is not registered for the XML
  reader.
- `ClientAsteroidManager`, 0x0058E6D0: the appearance template of a radial asteroid is not released.
- `CreatureObject::onRiderDismountedMount` 0x00435B30: the rider takes the whole transform of the mount.
- `ParticleEmitter::createSingleParticleQuad` 0x007A4350 compares two vectors exactly, without a tolerance.
- `CuiWidget3dObjectListViewer`: the later camera, paper doll and picking members are gone.


## Checks

Round 25 build, compared with round 24: member offsets 119 shifted (130 before), virtual slots 20 (21), stack
clean-up 24 (26), missing callees 735 (728), destructor and constructor shape 780 (780). `UICanvas` (A8) and
`CuiLayer::TextureCanvas` (C4) now have the original size. The new callee rows come from inlined helpers and from
overloads of `UICanvas::Translate`.

Globals: 28,395 functions checked, 26,738 with the same set, 23 with one missing.

Character-creation run in the game: one pass with the previous list and two passes with 141 more functions. The
picture matches the control picture. The live list has 20,540 functions, and 20,447 of them are installed; the
other 93 are not in the current hook table. `0x00B0CFC0` crashed on its own and stays out.

## New check

`tools/python/hook_const_check.py` compares the immediate constants of each rebuilt function with those of its
original. It is noisy (range checks are written as k or k+1, and x87 status masks differ), but it finds number
lists that a later version shifted. `tools/python/hook_float_check.py` does the same for decimal constants.
Folded products such as pi times 0.25 are its main noise.
