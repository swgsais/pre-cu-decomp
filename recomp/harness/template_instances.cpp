// Build glue, not reconstructed code.
//
// The compiler used for the rebuild expands these small template functions at
// every call and emits no function of their own, while the target has one for
// each type. Each line asks for that function so it can be compared and hooked.
// The type and the argument list come from the target's function (the bytes that
// `ret` removes and the type passed at the call sites).

#include "clientUserInterface/FirstClientUserInterface.h"
#include "clientUserInterface/CuiMediator.h"

#include "UIData.h"
#include "UIPage.h"
#include "UIButton.h"
#include "UICheckbox.h"
#include "UIColorEffector.h"
#include "UIComboBox.h"
#include "UIComposite.h"
#include "UIDataSource.h"
#include "UIEffector.h"
#include "UIEllipse.h"
#include "UIImage.h"
#include "UIImageStyle.h"
#include "UIList.h"
#include "UIListbox.h"
#include "UIOpacityEffector.h"
#include "UIPie.h"
#include "UIPopupMenu.h"
#include "UIRunner.h"
#include "UISliderbar.h"
#include "UITabbedPane.h"
#include "UITable.h"
#include "UIText.h"
#include "UITextbox.h"
#include "UITreeView.h"
#include "UIVolumePage.h"
#include "UIWidget.h"

template UIButton *CuiMediator::getCodeDataObject<UIButton>(UITypeID, UIButton *&, const char *, bool) const; // 0x00D58260
template UIButton *CuiMediator::getCodeDataObject<UIButton>(const UIData *, UITypeID, UIButton *&, const char *, bool) const; // 0x009C2DB0
template UICheckbox *CuiMediator::getCodeDataObject<UICheckbox>(UITypeID, UICheckbox *&, const char *, bool) const; // 0x00C75AD0
template UICheckbox *CuiMediator::getCodeDataObject<UICheckbox>(const UIData *, UITypeID, UICheckbox *&, const char *, bool) const; // 0x009C2EA0
template UIColorEffector *CuiMediator::getCodeDataObject<UIColorEffector>(UITypeID, UIColorEffector *&, const char *, bool) const; // 0x00D77280
template UIColorEffector *CuiMediator::getCodeDataObject<UIColorEffector>(const UIData *, UITypeID, UIColorEffector *&, const char *, bool) const; // 0x00D78D70
template UIImage *CuiMediator::getCodeDataObject<UIImage>(const UIData *, UITypeID, UIImage *&, const char *, bool) const; // 0x00BA91B0
template UIPie *CuiMediator::getCodeDataObject<UIPie>(const UIData *, UITypeID, UIPie *&, const char *, bool) const; // 0x00BA9D60
template UIComboBox *CuiMediator::getCodeDataObject<UIComboBox>(UITypeID, UIComboBox *&, const char *, bool) const; // 0x00FACB40
template UIComboBox *CuiMediator::getCodeDataObject<UIComboBox>(const UIData *, UITypeID, UIComboBox *&, const char *, bool) const; // 0x00C67B50
template UIComposite *CuiMediator::getCodeDataObject<UIComposite>(UITypeID, UIComposite *&, const char *, bool) const; // 0x00D582A0
template UIComposite *CuiMediator::getCodeDataObject<UIComposite>(const UIData *, UITypeID, UIComposite *&, const char *, bool) const; // 0x00BFA310
template UIDataSource *CuiMediator::getCodeDataObject<UIDataSource>(const UIData *, UITypeID, UIDataSource *&, const char *, bool) const; // 0x009C3080
template UIEffector *CuiMediator::getCodeDataObject<UIEffector>(UITypeID, UIEffector *&, const char *, bool) const; // 0x00FF90E0
template UIEffector *CuiMediator::getCodeDataObject<UIEffector>(const UIData *, UITypeID, UIEffector *&, const char *, bool) const; // 0x00BD3440
template UIEffector *UIPage::GetCodeDataObject<UIEffector>(const UIData *, UITypeID, UIEffector *&, const char *, bool) const; // 0x008838C0
template UIEllipse *CuiMediator::getCodeDataObject<UIEllipse>(UITypeID, UIEllipse *&, const char *, bool) const; // 0x00FF90C0
template UIEllipse *CuiMediator::getCodeDataObject<UIEllipse>(const UIData *, UITypeID, UIEllipse *&, const char *, bool) const; // 0x00FF9100
template UIImage *CuiMediator::getCodeDataObject<UIImage>(UITypeID, UIImage *&, const char *, bool) const; // 0x00D582E0
template UIImageStyle *CuiMediator::getCodeDataObject<UIImageStyle>(UITypeID, UIImageStyle *&, const char *, bool) const; // 0x00FD4BC0
template UIImageStyle *CuiMediator::getCodeDataObject<UIImageStyle>(const UIData *, UITypeID, UIImageStyle *&, const char *, bool) const; // 0x00FD4E10
template UIList *CuiMediator::getCodeDataObject<UIList>(const UIData *, UITypeID, UIList *&, const char *, bool) const; // 0x00BEEE40
template UIListbox *CuiMediator::getCodeDataObject<UIListbox>(const UIData *, UITypeID, UIListbox *&, const char *, bool) const; // 0x00BE1770
template UIOpacityEffector *CuiMediator::getCodeDataObject<UIOpacityEffector>(const UIData *, UITypeID, UIOpacityEffector *&, const char *, bool) const; // 0x00D46240
template UIPage *CuiMediator::getCodeDataObject<UIPage>(UITypeID, UIPage *&, const char *, bool) const; // 0x00C75B10
template UIPage *CuiMediator::getCodeDataObject<UIPage>(const UIData *, UITypeID, UIPage *&, const char *, bool) const; // 0x00BD0EA0
template UIPopupMenu *CuiMediator::getCodeDataObject<UIPopupMenu>(const UIData *, UITypeID, UIPopupMenu *&, const char *, bool) const; // 0x00DC61D0
template UIRunner *CuiMediator::getCodeDataObject<UIRunner>(const UIData *, UITypeID, UIRunner *&, const char *, bool) const; // 0x00D2E400
template UISliderbar *CuiMediator::getCodeDataObject<UISliderbar>(UITypeID, UISliderbar *&, const char *, bool) const; // 0x00D77260
template UISliderbar *CuiMediator::getCodeDataObject<UISliderbar>(const UIData *, UITypeID, UISliderbar *&, const char *, bool) const; // 0x00CCA960
template UITabbedPane *CuiMediator::getCodeDataObject<UITabbedPane>(UITypeID, UITabbedPane *&, const char *, bool) const; // 0x00C75AB0
template UITabbedPane *CuiMediator::getCodeDataObject<UITabbedPane>(const UIData *, UITypeID, UITabbedPane *&, const char *, bool) const; // 0x00C76950
template UITable *CuiMediator::getCodeDataObject<UITable>(UITypeID, UITable *&, const char *, bool) const; // 0x00FD4BA0
template UITable *CuiMediator::getCodeDataObject<UITable>(const UIData *, UITypeID, UITable *&, const char *, bool) const; // 0x00C67C40
template UIText *CuiMediator::getCodeDataObject<UIText>(UITypeID, UIText *&, const char *, bool) const; // 0x00D582C0
template UIText *CuiMediator::getCodeDataObject<UIText>(const UIData *, UITypeID, UIText *&, const char *, bool) const; // 0x00A68210
template UIText *UIPage::GetCodeDataObject<UIText>(UITypeID, UIText *&, const char *, bool) const; // 0x00EE6C50
template UITextbox *CuiMediator::getCodeDataObject<UITextbox>(const UIData *, UITypeID, UITextbox *&, const char *, bool) const; // 0x00C07560
template UITreeView *CuiMediator::getCodeDataObject<UITreeView>(UITypeID, UITreeView *&, const char *, bool) const; // 0x00D58280
template UITreeView *CuiMediator::getCodeDataObject<UITreeView>(const UIData *, UITypeID, UITreeView *&, const char *, bool) const; // 0x00CCA870
template UIVolumePage *CuiMediator::getCodeDataObject<UIVolumePage>(UITypeID, UIVolumePage *&, const char *, bool) const; // 0x00FB7600
template UIVolumePage *CuiMediator::getCodeDataObject<UIVolumePage>(const UIData *, UITypeID, UIVolumePage *&, const char *, bool) const; // 0x00BD0DB0
template UIWidget *CuiMediator::getCodeDataObject<UIWidget>(UITypeID, UIWidget *&, const char *, bool) const; // 0x00C75AF0
template UIWidget *CuiMediator::getCodeDataObject<UIWidget>(const UIData *, UITypeID, UIWidget *&, const char *, bool) const; // 0x009C2F90
template void CuiMediator::getCodeDataObject<UIButton>(UITypeID, UIButton *&, const char *) const; // 0x00D59D40
template void CuiMediator::getCodeDataObject<UIEllipse>(UITypeID, UIEllipse *&, const char *) const; // 0x00FF9080
template void CuiMediator::getCodeDataObject<UIPage>(UITypeID, UIPage *&, const char *) const; // 0x00FF9F50
template _STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > &_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >::operator+=(char); // 0x012ECB70
