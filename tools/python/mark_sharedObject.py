import sys
sys.path.insert(0, 'tools/python')
import symbols as registry

reg = registry.load()

# prefix -> unit (full repo-relative .cpp path). Longer prefixes first is
# handled by sorting at match time.
B = 'src/engine/shared/library/sharedObject/src/shared'
m = {
    'Appearance::':                        B + '/appearance/Appearance.cpp',
    'AppearanceTemplate::':                B + '/appearance/AppearanceTemplate.cpp',
    'NoRenderAppearance::':                B + '/appearance/NoRenderAppearance.cpp',
    'NoRenderAppearanceTemplate::':        B + '/appearance/NoRenderAppearanceTemplate.cpp',
    'TextAppearance::':                    B + '/appearance/TextAppearance.cpp',
    'Tweakable::':                         B + '/appearance/Tweakable.cpp',
    'ContainedByProperty::':               B + '/container/ContainedByProperty.cpp',
    'Container::':                         B + '/container/Container.cpp',
    'ContainerIterator::':                 B + '/container/Container.cpp',
    'ContainerConstIterator::':            B + '/container/Container.cpp',
    'SlottedContainer::':                  B + '/container/SlottedContainer.cpp',
    'SlottedContainmentProperty::':        B + '/container/SlottedContainmentProperty.cpp',
    'VolumeContainer::':                   B + '/container/VolumeContainer.cpp',
    'VolumeContainmentProperty::':         B + '/container/VolumeContainmentProperty.cpp',
    'Controller::':                        B + '/controller/Controller.cpp',
    'NetworkController::':                 B + '/controller/NetworkController.cpp',
    'BasicRangedIntCustomizationVariable::': B + '/customization/BasicRangedIntCustomizationVariable.cpp',
    'CustomizationVariable::':             B + '/customization/CustomizationVariable.cpp',
    'PaletteColorCustomizationVariable::': B + '/customization/PaletteColorCustomizationVariable.cpp',
    'RangedIntCustomizationVariable::':    B + '/customization/RangedIntCustomizationVariable.cpp',
    'Dynamics::':                          B + '/dynamics/Dynamics.cpp',
    'PulseDynamics::':                     B + '/dynamics/PulseDynamics.cpp',
    'RotationDynamics::':                  B + '/dynamics/RotationDynamics.cpp',
    'SeesawDynamics::':                    B + '/dynamics/SeesawDynamics.cpp',
    'SimpleDynamics::':                    B + '/dynamics/SimpleDynamics.cpp',
    'SpringDynamics::':                    B + '/dynamics/SpringDynamics.cpp',
    'StateDynamics::':                     B + '/dynamics/StateDynamics.cpp',
    'TrackingDynamics::':                  B + '/dynamics/TrackingDynamics.cpp',
    'MovementTable::':                     B + '/movement/MovementTable.cpp',
    'DebugNotification::':                 B + '/object/DebugNotification.cpp',
    'DebugYawedFloorNotification::':       B + '/object/DebugYawedFloorNotification.cpp',
    'MemoryBlockManagedObject::':          B + '/object/MemoryBlockManagedObject.cpp',
    'Object::':                            B + '/object/Object.cpp',
    'ObjectNotification::':                B + '/object/ObjectNotification.cpp',
    'CellProperty::':                      B + '/portal/CellProperty.cpp',
    'CellPropertyNamespace::':             B + '/portal/CellProperty.cpp',
    'PortalProperty::':                    B + '/portal/PortalProperty.cpp',
    'CustomizationDataProperty::':         B + '/property/CustomizationDataProperty.cpp',
    'LayerProperty::':                     B + '/property/LayerProperty.cpp',
    'Property::':                          B + '/property/Property.cpp',
    'World::':                             B + '/world/World.cpp',
}

order = sorted(m, key=len, reverse=True)
marked = 0
skipped_recon = 0
per_unit = {}
collisions = []
for va, f in reg.items():
    name = f.get('name', '')
    for p in order:
        if name.startswith(p):
            if f.get('status') == 'reconstructed':
                # Already belongs to a prior unit (D3/D4/earlier D5) or a
                # sharedObject header unit. Do not overwrite.
                skipped_recon += 1
                if f.get('unit') and f['unit'] != m[p]:
                    collisions.append((va, name, f['unit'], m[p]))
            else:
                f['status'] = 'reconstructed'
                f['unit'] = m[p]
                per_unit[m[p]] = per_unit.get(m[p], 0) + 1
                marked += 1
            break

if collisions:
    print('NOTE: %d already-reconstructed fns matched a prefix but were left as-is:' % len(collisions))
    for va, name, old, new in collisions[:20]:
        print(f'  {va} {name}  (kept {old})')

registry.save(reg)
print('marked', marked, 'functions across', len(per_unit), 'units')
for u in sorted(per_unit):
    print(f'  {per_unit[u]:4d}  {u}')
