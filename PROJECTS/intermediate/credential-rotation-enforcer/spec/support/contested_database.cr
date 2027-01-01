# ===================
# ©AngelaMos | 2026
# contested_database.cr
#
# Lets a spec step in around every change that a rotation makes
#
# A rotation touches its credential and its file only in the block of
# while_in_flight. before_change runs right before such a block, when another
# process can still take over the rotation. after_change runs at the end of the
# block, when nobody can yet. At that moment the connection is taken, so it must
# not ask the database for anything. Both get the number of the change. They are
# added to the class itself, because Crystal 1.22 cannot compile the specs once
# it has a subclass.
#
# Connects to:
#   sqlite_persistence.cr - the class that gets them
#   rotation_orchestrator_spec.cr - lets a second rotation take over
# ===================

require "../../src/cre/persistence/sqlite/sqlite_persistence"

class CRE::Persistence::Sqlite::SqlitePersistence
  property before_change : Int32 -> Nil = ->(_number : Int32) { }
  property after_change : Int32 -> Nil = ->(_number : Int32) { }

  @changes = 0

  def while_in_flight(rotation_id : UUID, wait : Bool = true, & : CRE::Persistence::Repos ->) : Bool
    number = @changes += 1
    @before_change.call(number)
    previous_def(rotation_id, wait) do |repos|
      yield repos
      @after_change.call(number)
    end
  end
end
