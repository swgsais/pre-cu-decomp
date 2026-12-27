#include "swgClientUserInterface/FirstSwgClientUserInterface.h"
#include "clientUserInterface/CuiMediatorFactory.h"
#include "clientUserInterface/CuiMediatorFactory_Constructor.h"
#include "swgClientUserInterface/FirstSwgClientUserInterface.h"
#include "swgClientUserInterface/SwgCuiMediatorFactorySetup.h"
#include "clientUserInterface/CuiBackdrop.h"
#include "clientUserInterface/CuiBugSubmissionPage.h"
#include "clientUserInterface/CuiColorPicker.h"
#include "clientUserInterface/CuiDeleteSkillConfirmation.h"
#include "clientUserInterface/CuiHueObject.h"
#include "clientUserInterface/CuiInputBox.h"
#include "clientUserInterface/CuiKeypad.h"
#include "clientUserInterface/CuiMediator.h"
#include "clientUserInterface/CuiMediatorFactory.h"
#include "clientUserInterface/CuiMediatorFactory_Constructor.h"
#include "clientUserInterface/CuiNotepad.h"
#include "clientUserInterface/CuiPopupHelp.h"
#include "clientUserInterface/CuiSetName.h"
#include "clientUserInterface/CuiShipSelfInfo.h"
#include "clientUserInterface/CuiShipTargetInfo.h"
#include "clientUserInterface/CuiTransfer.h"
#include "clientUserInterface/CuiTransition.h"
#include "clientUserInterface/CuiVehicleProto.h"
#include "sharedDebug/DebugFlags.h"
#include "sharedFoundation/Production.h"
#include "swgClientUserInterface/SwgCuiAuctionBid.h"
#include "swgClientUserInterface/SwgCuiAuctionBuy.h"
#include "swgClientUserInterface/SwgCuiAuctionDetails.h"
#include "swgClientUserInterface/SwgCuiAuctionList.h"
#include "swgClientUserInterface/SwgCuiAuctionSell.h"
#include "swgClientUserInterface/SwgCuiAvatarCreation.h"
#include "swgClientUserInterface/SwgCuiAvatarCustomize2.h"
#include "swgClientUserInterface/SwgCuiAvatarLocation2.h"
#include "swgClientUserInterface/SwgCuiAvatarSelection.h"
#include "swgClientUserInterface/SwgCuiAvatarSetupProf.h"
#include "swgClientUserInterface/SwgCuiAvatarSummary.h"
#include "swgClientUserInterface/SwgCuiBiographyEdit.h"
#include "swgClientUserInterface/SwgCuiChatRooms.h"
#include "swgClientUserInterface/SwgCuiClusterSelection.h"
#include "swgClientUserInterface/SwgCuiCommandBrowser.h"
#include "swgClientUserInterface/SwgCuiConsole.h"
#include "swgClientUserInterface/SwgCuiControlsMenu.h"
#include "swgClientUserInterface/SwgCuiCraftAssembly.h"
#include "swgClientUserInterface/SwgCuiCraftCustomize.h"
#include "swgClientUserInterface/SwgCuiCraftDraft.h"
#include "swgClientUserInterface/SwgCuiCraftExperiment.h"
#include "swgClientUserInterface/SwgCuiCraftOption.h"
#include "swgClientUserInterface/SwgCuiCraftSummary.h"
#include "swgClientUserInterface/SwgCuiCredits.h"
#include "swgClientUserInterface/SwgCuiDataStorage.h"
#include "swgClientUserInterface/SwgCuiDebugInfoPage.h"
#include "swgClientUserInterface/SwgCuiDroidCommand.h"
#include "swgClientUserInterface/SwgCuiExamine.h"
#include "swgClientUserInterface/SwgCuiExpMonitorBox.h"
#include "swgClientUserInterface/SwgCuiGameMenu.h"
#include "swgClientUserInterface/SwgCuiHarassmentReport.h"
#include "swgClientUserInterface/SwgCuiHolocron.h"
#include "swgClientUserInterface/SwgCuiHudGround.h"
#include "swgClientUserInterface/SwgCuiHudSpace.h"
#include "swgClientUserInterface/SwgCuiHyperspaceMap.h"
#include "swgClientUserInterface/SwgCuiImageDesignerDesigner.h"
#include "swgClientUserInterface/SwgCuiImageDesignerRecipient.h"
#include "swgClientUserInterface/SwgCuiIMEIndicator.h"
#include "swgClientUserInterface/SwgCuiIMEIndicatorSpace.h"
#include "swgClientUserInterface/SwgCuiIMEInput.h"
#include "swgClientUserInterface/SwgCuiInventory.h"
#include "swgClientUserInterface/SwgCuiLoadingGround.h"
#include "swgClientUserInterface/SwgCuiLoadingSpace.h"
#include "swgClientUserInterface/SwgCuiLocations.h"
#include "swgClientUserInterface/SwgCuiLoginScreen.h"
#include "swgClientUserInterface/SwgCuiMediatorTypes.h"
#include "swgClientUserInterface/SwgCuiMissionBrowser.h"
#include "swgClientUserInterface/SwgCuiMissionDetails.h"
#include "swgClientUserInterface/SwgCuiNetStatus.h"
#include "swgClientUserInterface/SwgCuiNews.h"
#include "swgClientUserInterface/SwgCuiOpt.h"
#include "swgClientUserInterface/SwgCuiPersistentMessageBrowser.h"
#include "swgClientUserInterface/SwgCuiPersistentMessageComposer.h"
#include "swgClientUserInterface/SwgCuiPlanetMap.h"
#include "swgClientUserInterface/SwgCuiQuestJournal.h"
#include "swgClientUserInterface/SwgCuiResourceExtraction.h"
#include "swgClientUserInterface/SwgCuiResourceExtraction_Hopper.h"
#include "swgClientUserInterface/SwgCuiResourceExtraction_Quantity.h"
#include "swgClientUserInterface/SwgCuiResourceExtraction_SetResource.h"
#include "swgClientUserInterface/SwgCuiResourceSplitter.h"
#include "swgClientUserInterface/SwgCuiSkills2.h"
#include "swgClientUserInterface/SwgCuiStatMigration.h"
#include "swgClientUserInterface/SwgCuiSceneSelection.h"
#include "swgClientUserInterface/SwgCuiServerDisconnected.h"
#include "swgClientUserInterface/SwgCuiService_TicketList_AddComment.h"
#include "swgClientUserInterface/SwgCuiShipChoose.h"
#include "swgClientUserInterface/SwgCuiShipComponentDetail.h"
#include "swgClientUserInterface/SwgCuiShipComponentManagement.h"
#include "swgClientUserInterface/SwgCuiShipView.h"
#include "swgClientUserInterface/SwgCuiSpaceAssignPlayerFormation.h"
#include "swgClientUserInterface/SwgCuiSpaceConversation.h"
#include "swgClientUserInterface/SwgCuiSpaceGroupLaunch.h"
#include "swgClientUserInterface/SwgCuiSpaceZoneMap.h"
#include "swgClientUserInterface/SwgCuiSplash.h"
#include "swgClientUserInterface/SwgCuiStructurePlacement.h"
#include "swgClientUserInterface/SwgCuiTicketPurchase.h"
#include "swgClientUserInterface/SwgCuiTrade.h"
#include "swgClientUserInterface/SwgCuiVendor.h"
#include "swgClientUserInterface/SwgCuiVendorSetPrice.h"
#include "swgClientUserInterface/SwgCuiWaypointMonitorBox.h"
#include "swgClientUserInterface/SwgCuiWeaponGroupAssignment.h"
#include "UIManager.h"
#include "UIPage.h"
#include "swgClientUserInterface/SwgCuiService.h"

template class CuiMediatorFactory::Constructor<CuiBackdrop>;
template class CuiMediatorFactory::Constructor<CuiBugSubmissionPage>;
template class CuiMediatorFactory::Constructor<CuiColorPicker>;
template class CuiMediatorFactory::Constructor<CuiDeleteSkillConfirmation>;
template class CuiMediatorFactory::Constructor<CuiHueObject>;
template class CuiMediatorFactory::Constructor<CuiInputBox>;
template class CuiMediatorFactory::Constructor<CuiKeypad>;
template class CuiMediatorFactory::Constructor<CuiNotepad>;
template class CuiMediatorFactory::Constructor<CuiPopupHelp>;
template class CuiMediatorFactory::Constructor<CuiSetName>;
template class CuiMediatorFactory::Constructor<CuiShipSelfInfo>;
template class CuiMediatorFactory::Constructor<CuiShipTargetInfo>;
template class CuiMediatorFactory::Constructor<CuiTransfer>;
template class CuiMediatorFactory::Constructor<CuiTransition>;
template class CuiMediatorFactory::Constructor<CuiVehicleProto>;
template class CuiMediatorFactory::Constructor<SwgCuiAuctionBid>;
template class CuiMediatorFactory::Constructor<SwgCuiAuctionBuy>;
template class CuiMediatorFactory::Constructor<SwgCuiAuctionDetails>;
template class CuiMediatorFactory::Constructor<SwgCuiAuctionList>;
template class CuiMediatorFactory::Constructor<SwgCuiAuctionSell>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarCreation>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarCustomize2>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarLocation2>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarSelection>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarSetupProf>;
template class CuiMediatorFactory::Constructor<SwgCuiAvatarSummary>;
template class CuiMediatorFactory::Constructor<SwgCuiBiographyEdit>;
template class CuiMediatorFactory::Constructor<SwgCuiChatRooms>;
template class CuiMediatorFactory::Constructor<SwgCuiClusterSelection>;
template class CuiMediatorFactory::Constructor<SwgCuiCommandBrowser>;
template class CuiMediatorFactory::Constructor<SwgCuiControlsMenu>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftAssembly>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftCustomize>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftDraft>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftExperiment>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftOption>;
template class CuiMediatorFactory::Constructor<SwgCuiCraftSummary>;
template class CuiMediatorFactory::Constructor<SwgCuiCredits>;
template class CuiMediatorFactory::Constructor<SwgCuiDataStorage>;
template class CuiMediatorFactory::Constructor<SwgCuiDebugInfoPage>;
template class CuiMediatorFactory::Constructor<SwgCuiDroidCommand>;
template class CuiMediatorFactory::Constructor<SwgCuiExamine>;
template class CuiMediatorFactory::Constructor<SwgCuiExpMonitorBox>;
template class CuiMediatorFactory::Constructor<SwgCuiGameMenu>;
template class CuiMediatorFactory::Constructor<SwgCuiHarassmentReport>;
template class CuiMediatorFactory::Constructor<SwgCuiHolocron>;
template class CuiMediatorFactory::Constructor<SwgCuiHudGround>;
template class CuiMediatorFactory::Constructor<SwgCuiHudSpace>;
template class CuiMediatorFactory::Constructor<SwgCuiHyperspaceMap>;
template class CuiMediatorFactory::Constructor<SwgCuiIMEIndicator>;
template class CuiMediatorFactory::Constructor<SwgCuiIMEIndicatorSpace>;
template class CuiMediatorFactory::Constructor<SwgCuiIMEInput>;
template class CuiMediatorFactory::Constructor<SwgCuiImageDesignerDesigner>;
template class CuiMediatorFactory::Constructor<SwgCuiImageDesignerRecipient>;
template class CuiMediatorFactory::Constructor<SwgCuiInventory>;
template class CuiMediatorFactory::Constructor<SwgCuiLoadingGround>;
template class CuiMediatorFactory::Constructor<SwgCuiLoadingSpace>;
template class CuiMediatorFactory::Constructor<SwgCuiLocations>;
template class CuiMediatorFactory::Constructor<SwgCuiLoginScreen>;
template class CuiMediatorFactory::Constructor<SwgCuiMissionBrowser>;
template class CuiMediatorFactory::Constructor<SwgCuiMissionDetails>;
template class CuiMediatorFactory::Constructor<SwgCuiNetStatus>;
template class CuiMediatorFactory::Constructor<SwgCuiNews>;
template class CuiMediatorFactory::Constructor<SwgCuiOpt>;
template class CuiMediatorFactory::Constructor<SwgCuiPersistentMessageBrowser>;
template class CuiMediatorFactory::Constructor<SwgCuiPersistentMessageComposer>;
template class CuiMediatorFactory::Constructor<SwgCuiPlanetMap>;
template class CuiMediatorFactory::Constructor<SwgCuiQuestJournal>;
template class CuiMediatorFactory::Constructor<SwgCuiResourceExtraction>;
template class CuiMediatorFactory::Constructor<SwgCuiResourceExtraction_Hopper>;
template class CuiMediatorFactory::Constructor<SwgCuiResourceExtraction_Quantity>;
template class CuiMediatorFactory::Constructor<SwgCuiResourceExtraction_SetResource>;
template class CuiMediatorFactory::Constructor<SwgCuiResourceSplitter>;
template class CuiMediatorFactory::Constructor<SwgCuiSceneSelection>;
template class CuiMediatorFactory::Constructor<SwgCuiServerDisconnected>;
template class CuiMediatorFactory::Constructor<SwgCuiService::TicketList::AddComment>;
template class CuiMediatorFactory::Constructor<SwgCuiShipChoose>;
template class CuiMediatorFactory::Constructor<SwgCuiShipComponentDetail>;
template class CuiMediatorFactory::Constructor<SwgCuiShipComponentManagement>;
template class CuiMediatorFactory::Constructor<SwgCuiShipView>;
template class CuiMediatorFactory::Constructor<SwgCuiSkills2>;
template class CuiMediatorFactory::Constructor<SwgCuiSpaceAssignPlayerFormation>;
template class CuiMediatorFactory::Constructor<SwgCuiSpaceConversation>;
template class CuiMediatorFactory::Constructor<SwgCuiSpaceGroupLaunch>;
template class CuiMediatorFactory::Constructor<SwgCuiSpaceZoneMap>;
template class CuiMediatorFactory::Constructor<SwgCuiSplash>;
template class CuiMediatorFactory::Constructor<SwgCuiStatMigration>;
template class CuiMediatorFactory::Constructor<SwgCuiStructurePlacement>;
template class CuiMediatorFactory::Constructor<SwgCuiTicketPurchase>;
template class CuiMediatorFactory::Constructor<SwgCuiTrade>;
template class CuiMediatorFactory::Constructor<SwgCuiVendor>;
template class CuiMediatorFactory::Constructor<SwgCuiVendorSetPrice>;
template class CuiMediatorFactory::Constructor<SwgCuiWaypointMonitorBox>;
template class CuiMediatorFactory::Constructor<SwgCuiWeaponGroupAssignment>;
