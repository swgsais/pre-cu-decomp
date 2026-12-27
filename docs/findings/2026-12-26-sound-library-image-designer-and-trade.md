# Sound with the older library, image designer and secure trade

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Sound

The original imports the Miles 6 interface: 3D providers and separate 3D samples (`HPROVIDER`, `H3DSAMPLE`).
The inherited source was written for a later Miles generation where a 3D sound is an ordinary sample. The
rebuilt code follows the original model:

- `Audio::install` (0x0040CB20) opens the 2D driver, lists the 3D providers, then opens the provider saved from
  the previous session or the default one (0x00411820, 0x004118D0, 0x00411920).
- 3D samples are allocated from the open provider and kept in their own map (0x01907FC0).
- Obstruction (0x01908050) and occlusion (0x0190804C) come from the configuration.

`Miles3dProvider.h` declares the few entry points the later library kit no longer has. The names and argument
sizes come from the import table of the target.

State of testing: 88 of the 171 rebuilt functions of this file run in the client. `Audio::install`, `alter`,
`serve` and the 3D provider functions compile, but are not hooked yet, because their variables are not bound to
those of the original. The in-game runs therefore do not prove those functions.

## Image designer

`ImageDesignChangeMessage` is 0x90 bytes, not 0x88: it carries a separate `statMigrationRequested` flag at 0x54.
The session record holds the same flag at 0x45. The later source folds this request into the design type.

## Secure trade

`ClientSecureTradeManager::initiateTrade` and its neighbours were compared one by one; 0x005E1B10 is
`removeItem`.

## Smaller corrections

About 35 functions were brought back to the original behaviour. Examples: the double click in an inventory
window has no group loot branch, the space conversation window looks at the bone `head`, and two animation
template loaders try the XML form of a file first.
