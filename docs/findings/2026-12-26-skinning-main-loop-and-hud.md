# Skinning, main loop, movement messages, HUD and toolbar

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## Observed in the target

| What | Where | Pre-CU |
|---|---|---|
| `SoftwareBlendSkeletalShaderPrimitive` | `fillVertexBuffer` 0x00809A40 | the previous rebuild of this function, live on its own, halved the shading detail of the picture; it is rewritten in the original form |
| Movement messages | `MessageQueueDataTransform`, `MessageQueueDataTransformWithParent`, `UpdateTransformMessage`, `UpdateTransformWithParentMessage` | fewer fields than later versions; the archive order now follows the original |
| `CuiBadgeManager`, `BadgesResponseMessage` | two units that no later source tree has | added |
| Main loop | `Game` | without the later-era timing additions |
| `SwgCuiHud`, `SwgCuiToolbar`, `FreeChaseCamera` | constructors and message handlers | original members and handlers only |

Several files carried additions from a modern fork (frame limiter, 64-bit paths, extra debug
output). They have no counterpart in the target and are removed from the units listed in the
commit.

## Result

Checks of the new build against the previous one, functions that fail:

| Check | Before | After |
|---|---|---|
| Member offsets | 174 | 161 |
| Virtual slots | 21 | 21 |
| Stack clean-up | 50 | 41 |
| Calls | 601 | 586 |
| Call shape | 756 | 801 |
| Any of these | 1,527 | 1,544 |

Class sizes that match: 723 (708 before). The rise in "call shape" comes from small deleting
destructors of message classes. That cause is inferred from the names in the list and is not
yet followed up.

## Not tested yet at the time of writing

This build has not been run in the client. The shading fix is therefore not confirmed.
